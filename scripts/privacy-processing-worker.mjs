import {createHash} from 'node:crypto';
import {runVerifiedOperation} from './verified-operation.mjs';
import {anonymizeSharedChatParticipant,EXPORT_ARTIFACT_MS,EXPORT_SECTIONS,
 projectExportSection,retentionDecision,verifiedExternalMediaCandidate} from './privacy-processing-policy.mjs';

const fail=code=>({ok:false,code});
const pageSize=20;
const opaque=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{16,256}$/.test(value);
const required=['eraseOwnedPage','anonymizeChatPage','readMediaPage','deleteVerifiedMedia',
 'reconcileDeletion','deleteAuth','readExportPage','writePrivateExport'];

// Provider adapters implement independently reviewed inventory and transactional
// guards. External calls reconcile by stable key and never blindly replay.
export function createPrivacyProcessingWorker({enabled=false,jobs,ports,authenticateWorker,workerUid,
 fieldMap,maxExportBytes,maxExportRows,now=Date.now,timeoutMs=20000}={}){
 if(enabled!==true)return Object.freeze({run:async()=>fail('UNAVAILABLE')});
 if(!['claim','pause','settle'].every(k=>typeof jobs?.[k]==='function')||
    !required.every(k=>typeof ports?.[k]==='function')||typeof authenticateWorker!=='function'||
    typeof workerUid!=='string'||!Number.isSafeInteger(maxExportRows)||maxExportRows<1||
    !Number.isSafeInteger(maxExportBytes)||maxExportBytes<1)
  throw Error('Privacy worker unavailable');

 async function buildExport(claim,context){
  const sections=Object.create(null);
  let count=0,encodedBytes=0;
  for(const section of EXPORT_SECTIONS){
   const rows=[];
   let cursor=null;
   const seen=new Set();
   do{
    context.checkpoint();
    const page=await ports.readExportPage({uid:claim.uid,section,cursor,limit:pageSize},context);
    if(page?.ownerMatches!==true||page.sharedDataRedacted!==true||
       page.privateMediaResolved!==true||page.retentionReviewed!==true||
       page.nextCursor!==null&&(!opaque(page.nextCursor)||seen.has(page.nextCursor)))return null;
    const safe=projectExportSection(section,page.rows,fieldMap,{maxRows:pageSize});
    if(!safe||page.nextCursor!==null&&!safe.length||(count+=safe.length)>maxExportRows)return null;
    for(const row of safe){
     encodedBytes+=Buffer.byteLength(JSON.stringify(row));
     if(encodedBytes>maxExportBytes)return null;
     rows.push(row);
    }
    cursor=page.nextCursor;
    seen.add(cursor);
   }while(cursor!==null);
   sections[section]=rows;
  }
  const bytes=Buffer.from(JSON.stringify(sections),'utf8');
  if(bytes.byteLength>maxExportBytes)return null;
  const sha256=createHash('sha256').update(bytes).digest('hex');
  context.checkpoint();
  const createdAt=now(),deleteAt=createdAt+EXPORT_ARTIFACT_MS;
  const artifact=await ports.writePrivateExport({...claim,bytes,sha256,createdAt,deleteAt,contentType:'application/json'},context);
  if(artifact?.private!==true||artifact.expiryEnforced!==true||artifact.uid!==claim.uid||artifact.requestId!==claim.requestId||
     artifact.sha256!==sha256||artifact.byteLength!==bytes.byteLength||!opaque(artifact.reference)||
     !Number.isSafeInteger(artifact.createdAt)||artifact.createdAt>now()||
     artifact.deleteAt!==artifact.createdAt+EXPORT_ARTIFACT_MS)return null;
  return {done:true,cursor:null,artifact:{uid:claim.uid,requestId:claim.requestId,
   reference:artifact.reference,byteLength:artifact.byteLength,sha256,createdAt:artifact.createdAt,deleteAt:artifact.deleteAt}};
 }
 async function advance(claim,context){
  const input={...claim,limit:pageSize};
  let result;
  switch(claim.step){
   case 'ownedData':
    result=await ports.eraseOwnedPage(input,context);
    if(result?.ownershipVerified!==true||result.retentionReviewed!==true)return null;
    break;
   case 'sharedChat':
    result=await ports.anonymizeChatPage(input,context,row=>anonymizeSharedChatParticipant(row,claim.uid));
    if(result?.participantAccessPreserved!==true||result.evidenceUnchanged!==true)return null;
    break;
   case 'externalMedia':{
    const page=await ports.readMediaPage(input,context);
    if(page?.inventoryVerified!==true||!Array.isArray(page.items)||page.items.length>pageSize)return null;
    const candidates=page.items.map(item=>verifiedExternalMediaCandidate(item,claim.uid));
    if(candidates.some(item=>!item))return null;
    const keys=candidates.map(item=>JSON.stringify([item.providerId,item.assetId,item.generation]));
    if(new Set(keys).size!==keys.length)return null;
    for(const [index,media] of candidates.entries()){
     context.checkpoint();
     const key=createHash('sha256').update(JSON.stringify([claim.idempotencyKey,keys[index]])).digest('hex');
     const proof=await ports.deleteVerifiedMedia({uid:claim.uid,requestId:claim.requestId,
      ...media,idempotencyKey:key,leaseUntil:claim.leaseUntil},context);
     if(proof?.guardVerified!==true||proof.absenceVerified!==true||proof.idempotencyKey!==key)return null;
    }
    result=page;
    break;
   }
   case 'reconcile':{
    const proof=await ports.reconcileDeletion(input,context);
    return proof?.inventoryComplete===true&&proof.sharedDataResolved===true&&proof.mediaResolved===true&&
     proof.retentionReviewed===true&&proof.recoveryStateDurable===true?{done:true,cursor:null}:null;
   }
   case 'auth':{
    const proof=await ports.deleteAuth(input,context);
    return proof?.uid===claim.uid&&proof.idempotencyKey===claim.idempotencyKey&&
     proof.absenceVerified===true?{done:true,cursor:null}:null;
   }
   case 'export':return buildExport(claim,context);
   default:return null;
  }
  if(typeof result?.done!=='boolean'||(result.done?result.nextCursor!==null:
    !opaque(result.nextCursor)||result.nextCursor===claim.cursor))return null;
  return {done:result.done,cursor:result.nextCursor};
 }
 return Object.freeze({run(requestId,{credential,signal}={}){
  return runVerifiedOperation({authenticate:authenticateWorker,credential,signal,timeoutMs,now,run:async context=>{
   if(context.actorUid!==workerUid)return fail('DENIED');
   const options={credential,signal:context.signal};
   const claimed=await jobs.claim({requestId},options);
   if(!claimed.ok)return claimed;
   const {claim}=claimed;
   const scoped={signal:context.signal,deadlineAt:Math.min(context.deadlineAt,claim.leaseUntil),
    checkpoint(){context.checkpoint();if(now()>=claim.leaseUntil)throw Error('Lease lost');}};
   scoped.checkpoint();
   context.markMutationAttempted();
   const outcome=await advance(claim,scoped);
   scoped.checkpoint();
   if(!outcome)return jobs.pause({requestId,step:claim.step,attempt:claim.attempt},options);
   return jobs.settle({requestId,step:claim.step,attempt:claim.attempt,outcome},options);
  }});
 }});
}

// Apply an exact current record inside its inventory transaction. The port
// binds the real class trigger and reads holds with an authorized resolver.
export function createPrivacyRetentionProcessor({enabled=false,authenticateWorker,workerUid,
 transaction,readCandidate,readHold,prepareExpiry,appendAudit,now=Date.now,timeoutMs=5000}={}){
 if(enabled!==true)return async()=>fail('UNAVAILABLE');
 if(![authenticateWorker,transaction,readCandidate,readHold,prepareExpiry,appendAudit].every(fn=>typeof fn==='function'))
  throw Error('Privacy retention unavailable');
 return (reference,{credential,signal}={})=>runVerifiedOperation({authenticate:authenticateWorker,credential,signal,now,timeoutMs,
  run:context=>{
   if(context.actorUid!==workerUid)return fail('DENIED');
   return transaction(async tx=>{
    const record=await readCandidate(tx,reference,context);
    if(!record)return fail('NOT_FOUND');
    const hold=await readHold(tx,record,context),decision=retentionDecision({record,hold,now:now()});
    if(decision!=='DUE')return {ok:true,status:decision};
    const prepared=await prepareExpiry(tx,record,context);
    if(typeof prepared?.commit!=='function')return fail('REVIEW_REQUIRED');
    context.markMutationAttempted();
    prepared.commit();
    appendAudit(tx,{dataClass:record.dataClass,recordId:record.recordId,action:'expired',workerUid});
    return {ok:true,status:'EXPIRED'};
   });
  }});
}

// Hold commands are separate from worker authority and require case-scoped
// server authorization. Releasing a hold never runs retention or deletion.
export function createPrivacyLegalHoldService({enabled=false,authenticateApprover,authorizeHold,
 transaction,readHold,writeHold,appendAudit,now=Date.now,timeoutMs=5000}={}){
 if(enabled!==true)return async()=>fail('UNAVAILABLE');
 if(![authenticateApprover,authorizeHold,transaction,readHold,writeHold,appendAudit].every(fn=>typeof fn==='function'))
  throw Error('Privacy hold service unavailable');
 return (command,{credential,signal}={})=>runVerifiedOperation({
  authenticate:authenticateApprover,credential,signal,now,timeoutMs,run:context=>transaction(async tx=>{
   const clock=now(),{action,holdId,dataClass,recordId,reasonCode,reviewAt,expiresAt}=command??{};
   const safe=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
   if(!['place','release'].includes(action)||![holdId,dataClass,recordId,reasonCode].every(safe)||
      !Number.isSafeInteger(clock)||action==='place'&&(!Number.isSafeInteger(reviewAt)||
      !Number.isSafeInteger(expiresAt)||reviewAt<=clock||expiresAt<reviewAt))return fail('VALIDATION_FAILED');
   const scope={action,holdId,dataClass,recordId,reasonCode,approver:context.actorUid};
   if(await authorizeHold(tx,scope,context)!==true)return fail('DENIED');
   const current=await readHold(tx,{dataClass,recordId},context);
   if(current===undefined)return fail('REVIEW_REQUIRED');
   if(action==='place'?current!==null:current?.holdId!==holdId||
      current?.dataClass!==dataClass||current?.recordId!==recordId)return fail('CONFLICT');
   context.markMutationAttempted();
   writeHold(tx,{dataClass,recordId},action==='place'?{holdId,dataClass,recordId,reasonCode,
    approver:context.actorUid,reviewAt,expiresAt,authorized:true}:null);
   appendAudit(tx,{action:action==='place'?'hold_placed':'hold_released',holdId,dataClass,recordId,
    reasonCode,actorUid:context.actorUid});
   return {ok:true};
  })
 });
}
