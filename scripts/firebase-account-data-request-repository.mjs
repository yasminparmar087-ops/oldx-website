import {createHash} from 'node:crypto';
import {bindRequestOwner,isDataRequestStatus,isRequestRetryDuplicate,validateDataRequest} from './data-request-policy.mjs';
import {copyRecord,isolatedFirestoreContext} from './isolated-firestore-context.mjs';
import {createProviderDiscoveryCursorCodec} from './provider-discovery-cursor.mjs';
import {runVerifiedOperation} from './verified-operation.mjs';

const roles=['requests','active','audits'];
const fail=code=>({ok:false,code});
const requestId=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);

export function projectAccountDataRequest(value){
 const row=copyRecord(value,['requestId','type','status']);
 return row&&requestId(row.requestId)&&['export','deletion'].includes(row.type)&&
  isDataRequestStatus(row.status)?row:null;
}

// Source-only isolated repository. Intake and status only; workers own any transition.
export function createIsolatedAccountDataRequestRepository({
 enabled=false,firestore,sdk,schema,authenticate,cursorKey,policyVersion,timeoutMs=5000,now=Date.now
}={}){
 if(enabled!==true)return Object.freeze({
  create:async()=>fail('UNAVAILABLE'),get:async()=>fail('UNAVAILABLE'),list:async()=>fail('UNAVAILABLE')
 });
 const {db,collections}=isolatedFirestoreContext({firestore,sdk,schema,roles});
 if(!(cursorKey instanceof Uint8Array)||cursorKey.byteLength!==32||typeof policyVersion!=='string'||
    !/^v[1-9][0-9]{0,8}$/.test(policyVersion)||
    !['collection','where','orderBy','limit','query','startAfter','getDocsFromServer'].every(method=>typeof sdk[method]==='function'))
  throw new TypeError('Account data request configuration unavailable.');
 const hash=(...parts)=>createHash('sha256').update(JSON.stringify(['account-data-request.v1',...parts])).digest('hex');
 const cursorCodec=createProviderDiscoveryCursorCodec({key:cursorKey,now});
 const ref=(role,id)=>sdk.doc(db,collections[role],id);
 const read=async(tx,location)=>{const result=await tx.get(location);return result.exists()?result.data():null;};
 const scoped=(options,run)=>runVerifiedOperation({authenticate,credential:options?.credential,
  signal:options?.signal,run,timeoutMs,now});
 function project(record,owner,id){
  if(record?.uid!==owner||record.requestId!==id)return null;
  return projectAccountDataRequest({requestId:id,type:record.type,status:record.status});
 }
 return Object.freeze({
  async create(input,options){
   const request=validateDataRequest(copyRecord(input,['type','idempotencyKey']));
   if(!request.ok)return fail(request.code);
   return scoped(options,context=>sdk.runTransaction(db,async tx=>{
    const owner=bindRequestOwner(context.actorUid).uid;
    const id=hash('request',owner,request.idempotencyKey),keyHash=hash('idempotency',owner,request.idempotencyKey);
    const location=ref('requests',id),existing=await read(tx,location);
    if(existing){
     const result=project(existing,owner,id);
     if(!result)return fail('UNAVAILABLE');
     return result.type===request.type&&isRequestRetryDuplicate(existing.idempotencyKeyHash,keyHash)?
      {ok:true,request:result}:fail('IDEMPOTENCY_CONFLICT');
    }
    const slot=ref('active',hash('active',owner,request.type)),active=await read(tx,slot);
    if(active){
     if(!requestId(active.requestId))return fail('UNAVAILABLE');
     const prior=project(await read(tx,ref('requests',active.requestId)),owner,active.requestId);
     if(!prior||prior.type!==request.type)return fail('UNAVAILABLE');
     if(prior.status!=='completed')return fail('REQUEST_PENDING');
    }
    const result={requestId:id,type:request.type,status:'received'},timestamp=sdk.serverTimestamp();
    context.markMutationAttempted();
    tx.set(location,{...result,uid:owner,idempotencyKeyHash:keyHash,policyVersion,createdAt:timestamp,updatedAt:timestamp});
    tx.set(slot,{requestId:id});
    tx.set(ref('audits',id),{requestId:id,uid:owner,type:request.type,action:'received',policyVersion,createdAt:timestamp});
    return {ok:true,request:result};
   },{maxAttempts:3}));
  },
  async get(input,options){
   const request=copyRecord(input,['requestId']);
   if(!requestId(request?.requestId))return fail('VALIDATION_FAILED');
   return scoped(options,context=>sdk.runTransaction(db,async tx=>{
    const row=await read(tx,ref('requests',request.requestId));context.checkpoint();
    const result=project(row,context.actorUid,request.requestId);
    return result?{ok:true,request:result}:fail('NOT_FOUND');
   },{maxAttempts:3}));
  },
  async list(input,options){
   const request=copyRecord(input,['pageSize','cursor']);
   if(!request||!Number.isInteger(request.pageSize)||request.pageSize<1||request.pageSize>20||
      request.cursor!==null&&(typeof request.cursor!=='string'||!request.cursor||request.cursor.length>1024))
    return fail('VALIDATION_FAILED');
   return scoped(options,async context=>{
    const scope=hash('list',context.actorUid,request.pageSize);
    const anchor=request.cursor===null?null:copyRecord(cursorCodec.readCursor(request.cursor),['scope','after']);
    if(request.cursor!==null&&(!anchor||anchor.scope!==scope||!requestId(anchor.after)))return fail('CURSOR_INVALID');
    const snapshot=await sdk.getDocsFromServer(sdk.query(sdk.collection(db,collections.requests),
     sdk.where('uid','==',context.actorUid),sdk.orderBy('requestId','asc'),
     ...(anchor?[sdk.startAfter(anchor.after)]:[]),sdk.limit(request.pageSize+1)));
    context.checkpoint();
    if(snapshot?.metadata?.fromCache!==false||snapshot.metadata.hasPendingWrites!==false||
       !Array.isArray(snapshot.docs)||snapshot.docs.length>request.pageSize+1)return fail('UNAVAILABLE');
    let after=anchor?.after??'';
    const rows=[];
    for(const doc of snapshot.docs){
     const row=project(doc.data(),context.actorUid,doc.id);
     if(!row||row.requestId<=after)return fail('UNAVAILABLE');
     after=row.requestId;rows.push(row);
    }
    const items=rows.slice(0,request.pageSize);
    const nextCursor=rows.length>request.pageSize?cursorCodec.issueCursor({scope,after:items.at(-1).requestId}):null;
    return {ok:true,items,nextCursor};
   });
  }
 });
}
