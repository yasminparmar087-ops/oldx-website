import {createHash} from 'node:crypto';
import {bindRequestOwner,isDataRequestStatus,isRequestRetryDuplicate,validateDataRequest} from './data-request-policy.mjs';
import {copyRecord,isolatedFirestoreContext} from './isolated-firestore-context.mjs';
import {createProviderDiscoveryCursorCodec} from './provider-discovery-cursor.mjs';
import {DELETION_CANCEL_MS,EXPORT_ACCESS_MS,EXPORT_ARTIFACT_MS,DELETION_STEPS} from './privacy-processing-policy.mjs';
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
 enabled=false,firestore,sdk,schema,authenticate,cursorKey,policyVersion,processing,timeoutMs=5000,now=Date.now
}={}){
 if(enabled!==true)return Object.freeze({
  create:async()=>fail('UNAVAILABLE'),cancel:async()=>fail('UNAVAILABLE'),get:async()=>fail('UNAVAILABLE'),list:async()=>fail('UNAVAILABLE')
 });
 const {db,collections}=isolatedFirestoreContext({firestore,sdk,schema,roles});
 if(!(cursorKey instanceof Uint8Array)||cursorKey.byteLength!==32||typeof policyVersion!=='string'||
    !/^v[1-9][0-9]{0,8}$/.test(policyVersion)||
    !['collection','where','orderBy','limit','query','startAfter','getDocsFromServer'].every(method=>typeof sdk[method]==='function'))
  throw new TypeError('Account data request configuration unavailable.');
 const activeProcessing=processing?.enabled===true;
 if(activeProcessing&&(policyVersion!=='v1'||!Number.isSafeInteger(processing.maxExportBytes)||processing.maxExportBytes<1||!['prepareRestriction','prepareCancellation','readExport'].every(k=>typeof processing[k]==='function')))
  throw Error('Privacy processing unavailable');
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
 async function workerTransaction(input,options,action){
  if(!activeProcessing||typeof processing.authenticateWorker!=='function'||!requestId(input?.requestId))
   return fail('UNAVAILABLE');
  return runVerifiedOperation({authenticate:processing.authenticateWorker,credential:options?.credential,
   signal:options?.signal,timeoutMs,now,run:context=>sdk.runTransaction(db,async tx=>{
    const location=ref('requests',input.requestId),row=await read(tx,location),flow=row?.workflow,clock=now();
    if(context.actorUid!==processing.workerUid||row?.uid===context.actorUid||row?.policyVersion!=='v1'||
       !project(row,row?.uid,input.requestId)||!flow||!Number.isSafeInteger(clock)||
       !Number.isSafeInteger(flow.started)||!Number.isSafeInteger(flow.step)||!Number.isSafeInteger(flow.attempt)||
       !Number.isSafeInteger(flow.leaseUntil)||!['received','processing','waitingReview'].includes(row.status))return fail('NOT_FOUND');
    if(row.type==='deletion'&&(!Number.isSafeInteger(flow.cancelUntil)||clock<flow.cancelUntil))return fail('CANCELLATION_OPEN');
    const step=row.type==='deletion'?DELETION_STEPS[flow.step]:flow.step===0?'export':null;
    if(!step)return fail('UNAVAILABLE');
    const write=(next,verb)=>{
     context.markMutationAttempted();
     tx.set(location,{...next,updatedAt:sdk.serverTimestamp()});
     tx.set(ref('audits',hash(verb,row.requestId,flow.step,next.workflow.attempt)),
      {requestId:row.requestId,action:verb,step,createdAt:sdk.serverTimestamp()});
    };
    return action({row,flow,clock,step,write,tx,context});
   },{maxAttempts:3})});
 }
 return Object.freeze({
  processingEnabled:activeProcessing,
  claim(input,options){
   return workerTransaction(input,options,async({row,flow,clock,step,write,tx,context})=>{
    const leaseMs=processing.leaseMs;
    if(!Number.isSafeInteger(leaseMs)||leaseMs<1||!Number.isSafeInteger(clock+leaseMs)||flow.attempt>=Number.MAX_SAFE_INTEGER)return fail('UNAVAILABLE');
    if(flow.leaseUntil>clock)return fail('BUSY');
    if(typeof processing.allowStep!=='function'||await processing.allowStep(tx,{uid:row.uid,requestId:row.requestId,step},
     {signal:context.signal})!==true){
     if(row.status!=='waitingReview')write({...row,status:'waitingReview'},'processing_review');
     return fail('REVIEW_REQUIRED');
    }
    const attempt=flow.attempt+1,leaseUntil=clock+leaseMs;
    write({...row,status:'processing',workflow:{...flow,attempt,leaseUntil}},'processing_claimed');
    return {ok:true,claim:{uid:row.uid,requestId:row.requestId,step,cursor:flow.cursor,attempt,leaseUntil,
     idempotencyKey:hash('step',row.requestId,step,flow.cursor)}};
   });
  },
  pause(input,options){
   return workerTransaction(input,options,({row,flow,clock,step,write})=>{
    if(flow.attempt!==input.attempt||flow.leaseUntil<=clock||step!==input.step)return fail('LEASE_LOST');
    write({...row,status:'waitingReview'},'processing_review');
    return fail('REVIEW_REQUIRED');
   });
  },
  settle(input,options){
   return workerTransaction(input,options,({row,flow,clock,step,write})=>{
    if(flow.attempt!==input.attempt||flow.leaseUntil<=clock||step!==input.step)return fail('LEASE_LOST');
    const outcome=copyRecord(input.outcome,step==='export'?['done','cursor','artifact']:['done','cursor']);
    if(!outcome||typeof outcome.done!=='boolean'||(outcome.done?outcome.cursor!==null:
       typeof outcome.cursor!=='string'||!outcome.cursor||outcome.cursor.length>256||outcome.cursor===flow.cursor)||
       ['auth','export'].includes(step)&&!outcome.done)return fail('UNAVAILABLE');
    const complete=outcome.done&&['auth','export'].includes(step);
    const artifact=step==='export'?copyRecord(outcome.artifact,
     ['uid','requestId','createdAt','deleteAt','reference','byteLength','sha256']):null;
    if(step==='export'&&(!artifact||artifact.uid!==row.uid||artifact.requestId!==row.requestId||
       typeof artifact.reference!=='string'||!/^[A-Za-z0-9_-]{16,256}$/.test(artifact.reference)||
       !Number.isSafeInteger(artifact.createdAt)||artifact.createdAt>clock||clock-artifact.createdAt>=EXPORT_ACCESS_MS||
       artifact.deleteAt!==artifact.createdAt+EXPORT_ARTIFACT_MS||
       !Number.isSafeInteger(artifact.byteLength)||artifact.byteLength<1||artifact.byteLength>processing.maxExportBytes||
       !requestId(artifact.sha256)))return fail('UNAVAILABLE');
    write({...row,status:complete?'completed':'processing',...(artifact?{artifact}:{}),
     workflow:{...flow,step:flow.step+Number(outcome.done),cursor:outcome.cursor,leaseUntil:0}},'processing_settled');
    return {ok:true,status:complete?'completed':'processing'};
   });
  },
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
     if(!['completed','cancelled'].includes(prior.status))return fail('REQUEST_PENDING');
    }
    const result={requestId:id,type:request.type,status:'received'},timestamp=sdk.serverTimestamp();
    const started=now();
    const workflow=activeProcessing?{started,cancelUntil:request.type==='deletion'?started+DELETION_CANCEL_MS:null,
     step:0,cursor:null,attempt:0,leaseUntil:0}:null;
    if(workflow&&!Number.isSafeInteger(started))return fail('UNAVAILABLE');
    const freeze=workflow&&request.type==='deletion'?
     await processing.prepareRestriction(tx,{uid:owner,requestId:id},{signal:context.signal}):null;
    if(workflow&&request.type==='deletion'&&(typeof freeze?.commit!=='function'||
       freeze.publicListingsHidden!==true||freeze.publicContactHidden!==true||freeze.ordinaryWritesBlocked!==true))return fail('UNAVAILABLE');
    context.markMutationAttempted();
    freeze?.commit();
    tx.set(location,{...result,uid:owner,idempotencyKeyHash:keyHash,policyVersion,createdAt:timestamp,updatedAt:timestamp,
     ...(workflow?{workflow}:{})});
    tx.set(slot,{requestId:id});
    tx.set(ref('audits',id),{requestId:id,uid:owner,type:request.type,action:'received',policyVersion,createdAt:timestamp});
    return {ok:true,request:result};
   },{maxAttempts:3}));
  },
  async cancel(input,options){
   const request=copyRecord(input,['requestId']);
   if(!activeProcessing)return fail('UNAVAILABLE');
   if(!requestId(request?.requestId))return fail('VALIDATION_FAILED');
   return scoped(options,context=>sdk.runTransaction(db,async tx=>{
    const location=ref('requests',request.requestId),row=await read(tx,location);
    const safe=project(row,context.actorUid,request.requestId);
    if(!safe||safe.type!=='deletion')return fail('NOT_FOUND');
    if(safe.status==='cancelled')return {ok:true,request:safe};
    if(row.status!=='received'||!Number.isSafeInteger(row.workflow?.cancelUntil)||
       now()>=row.workflow.cancelUntil||row.workflow.attempt!==0)return fail('CANCELLATION_CLOSED');
    const undo=await processing.prepareCancellation(tx,{uid:context.actorUid,requestId:request.requestId},
     {signal:context.signal});
    if(typeof undo?.commit!=='function'||undo.requestBound!==true)return fail('UNAVAILABLE');
    context.markMutationAttempted();
    undo.commit();
    tx.set(location,{...row,status:'cancelled',updatedAt:sdk.serverTimestamp()});
    tx.set(ref('audits',hash('cancel',request.requestId)),{requestId:request.requestId,action:'cancelled',createdAt:sdk.serverTimestamp()});
    return {ok:true,request:{...safe,status:'cancelled'}};
   },{maxAttempts:3}));
  },
  async download(input,options){
   const request=copyRecord(input,['requestId']);
   if(!activeProcessing)return fail('UNAVAILABLE');
   if(!requestId(request?.requestId))return fail('VALIDATION_FAILED');
   return scoped(options,async context=>{
    const access=await sdk.runTransaction(db,async tx=>{
     const row=await read(tx,ref('requests',request.requestId)),artifact=row?.artifact,clock=now();
     if(!project(row,context.actorUid,request.requestId)||row.type!=='export'||row.status!=='completed'||
        !artifact||artifact.uid!==context.actorUid||artifact.requestId!==request.requestId||
        !Number.isSafeInteger(artifact.byteLength)||artifact.byteLength<1||
        artifact.byteLength>processing.maxExportBytes||
        !Number.isSafeInteger(artifact.createdAt)||artifact.createdAt>clock||
        artifact.deleteAt!==artifact.createdAt+EXPORT_ARTIFACT_MS||clock-artifact.createdAt>=EXPORT_ACCESS_MS)
      return null;
     // Commit the access decision before handing private bytes to the requester.
     context.checkpoint();
     tx.set(ref('audits',hash('download',request.requestId,artifact.accessCount??0)),
      {requestId:request.requestId,action:'export_access',createdAt:sdk.serverTimestamp()});
     tx.set(ref('requests',request.requestId),{...row,artifact:{...artifact,accessCount:(artifact.accessCount??0)+1}});
     return artifact;
    },{maxAttempts:3});
    if(!access)return fail('NOT_FOUND');
    const bytes=await processing.readExport({uid:context.actorUid,requestId:request.requestId,artifact:access},{signal:context.signal});
    context.checkpoint();
    if(now()-access.createdAt>=EXPORT_ACCESS_MS||!(bytes instanceof Uint8Array)||
       bytes.byteLength!==access.byteLength||
       createHash('sha256').update(bytes).digest('hex')!==access.sha256)return fail('UNAVAILABLE');
    return {ok:true,bytes};
   });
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
