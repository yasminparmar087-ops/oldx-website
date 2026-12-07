import {createHash} from 'node:crypto';
import {isolatedFirestoreContext,copyRecord,privacyRestricted,safeId} from './isolated-firestore-context.mjs';
import {runVerifiedOperation} from './verified-operation.mjs';
import {anonymizeSharedChatParticipant,RETENTION_V1} from './privacy-processing-policy.mjs';
import {productMessageFacts,productMessageVisible} from './product-message-facts.mjs';
import {providerMessageFacts,providerMessageVisible} from './provider-message-facts.mjs';

const hash=parts=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
const requestId=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const unavailable=()=>({ok:false,code:'UNAVAILABLE'});
const marker=value=>copyRecord(value,['requestId','state']);
const states=['restricted','anonymized'];
const groupKeys=['marketplace','provider','productChat'];
async function row(tx,ref){
 const snapshot=await tx.get(ref);
 return snapshot.exists()?snapshot.data():null;
}

// Uses the existing actor rows read by publication, contact and write
// repositories. No live namespace or account-data worker is enabled here.
export function createIsolatedPrivacyRestrictionAdapters({enabled=false,firestore,sdk,actorCollections,auditCollection,verifyWriteBoundary,authorizeSharedStep,now=Date.now}={}){
 if(enabled!==true)return Object.freeze({prepareRestriction:async()=>null,prepareCancellation:async()=>null,
  anonymizeChatPage:async()=>null});
 const actors=copyRecord(actorCollections,groupKeys);
 if(!actors||typeof verifyWriteBoundary!=='function'||typeof authorizeSharedStep!=='function'||!/^testOldx[A-Za-z0-9]{1,48}$/.test(auditCollection??'')||
    new Set([...Object.values(actors),auditCollection]).size!==4||
    Object.values(actors).some(path=>typeof path!=='string'||!/^test(?:Oldx|Provider)[A-Za-z0-9]{1,48}$/.test(path)))
  throw Error('Privacy actor mapping unavailable');
 const {db}=isolatedFirestoreContext({firestore,sdk,schema:{audit:auditCollection},roles:['audit']});
 async function prepare(tx,scope,phase,{signal,checkpoint}={}){
  if(!safeId(scope?.uid)||!requestId(scope.requestId)||signal?.aborted)return null;
  const records=[];
  for(const path of Object.values(actors)){
   const ref=sdk.doc(db,path,scope.uid),data=await row(tx,ref),current=marker(data?.privacyRestriction);
   if(data?.uid!==scope.uid||
      (phase==='restrict'?privacyRestricted(data):
       !current||current.requestId!==scope.requestId||
       !(phase==='cancel'?current.state==='restricted':states.includes(current.state))))return null;
   records.push({ref,data});
  }
  checkpoint?.();
  if(signal?.aborted)return null;
  if(phase==='anonymize'&&records.every(({data})=>data.privacyRestriction.state==='anonymized'))
   return {commit(){}};
  return {commit(){
   for(const {ref,data} of records){
    const {privacyRestriction,...current}=data;
    const next=phase==='cancel'?current:{...current,privacyRestriction:{
     requestId:scope.requestId,state:phase==='restrict'?'restricted':'anonymized'}};
    tx.set(ref,next);
   }
   if(phase==='anonymize')tx.set(sdk.doc(db,auditCollection,hash(['chatProjection',scope.requestId])),{
    requestId:scope.requestId,action:'shared_chat_projection_anonymized',createdAt:sdk.serverTimestamp()
   });
  }};
 }
 return Object.freeze({
  async prepareRestriction(tx,scope,options){
   if(await verifyWriteBoundary(tx,scope,options)!==true)return null;
   const prepared=await prepare(tx,scope,'restrict',options);
   return prepared?{...prepared,publicListingsHidden:true,publicContactHidden:true,ordinaryWritesBlocked:true}:null;
  },
  async prepareCancellation(tx,scope,options){
   const prepared=await prepare(tx,scope,'cancel',options);
   return prepared?{...prepared,requestBound:true}:null;
  },
  async anonymizeChatPage(scope,context){
   if(scope?.cursor!==null||scope.step!=='sharedChat'||!Number.isSafeInteger(scope.leaseUntil)||
      scope.leaseUntil<=now()||typeof context?.checkpoint!=='function')return null;
   return sdk.runTransaction(db,async tx=>{
    if(await authorizeSharedStep(tx,scope,context)!==true)return null;
    const prepared=await prepare(tx,scope,'anonymize',context);
    if(!prepared)return null;
    context.checkpoint();
    if(now()>=scope.leaseUntil)return null;
    prepared.commit();
    return {done:true,nextCursor:null,participantAccessPreserved:true,evidenceUnchanged:true};
   },{maxAttempts:3});
  }
 });
}

// Read-only retained history. Writes, media retrieval and notification replay
// use their original ports. A reviewed retention/hold resolver must approve
// this exact viewer, peer and canonical conversation before any page is read.
export function createIsolatedRetainedChatReader({enabled=false,firestore,sdk,schema,
 authenticate,allowRetainedThread,timeoutMs=5000,now=Date.now}={}){
 if(enabled!==true)return async()=>unavailable();
 const roles=['productActors','productThreads','productMessages','productBlocks',
  'providerActors','providerThreads','providerMessages','providerBlocks','enquiries'];
 if(typeof allowRetainedThread!=='function'||typeof authenticate!=='function')throw Error('Retained history authority unavailable');
 const {db,collections}=isolatedFirestoreContext({firestore,sdk,schema,roles});
 const lookup=(tx,table,id)=>row(tx,sdk.doc(db,collections[table],id));
 async function authorize(tx,{kind,threadId,expectedRevision},context){
    const uid=context.actorUid,product=kind==='product';
    const thread=await lookup(tx,kind+'Threads',threadId);
    if(!thread||thread.revision!==expectedRevision||
       (product?thread.id!==threadId||thread.messageCount!==thread.revision||
        !safeId(thread.productId)||hash([thread.productId,thread.buyerUid,thread.sellerUid])!==threadId:
        thread.enquiryId!==threadId||!safeId(thread.providerId)))return null;
    const peer=product?thread.sellerUid:thread.providerUid,buyer=thread.buyerUid;
    if(!safeId(buyer)||!safeId(peer)||buyer===peer||![buyer,peer].includes(uid))return null;
    if(!product){
     const enquiry=await lookup(tx,'enquiries',threadId);
     if(enquiry?.id!==threadId||enquiry.providerId!==thread.providerId||enquiry.buyerUid!==buyer||
        enquiry.providerUid!==peer||enquiry.service!==thread.service)return null;
    }
    const other=uid===buyer?peer:buyer;
    const self=await lookup(tx,kind+'Actors',uid),counterparty=await lookup(tx,kind+'Actors',other);
    const authority=marker(counterparty?.privacyRestriction);
    if(self?.uid!==uid||self.suspended!==false||self[product?'canInteract':'canEnquire']!==true||
       privacyRestricted(self)||counterparty?.uid!==other||!requestId(authority?.requestId)||
       !states.includes(authority.state))return null;
    for(const [from,to] of [[uid,other],[other,uid]]){
     const edge=await lookup(tx,kind+'Blocks',hash([from,to]));
     if(edge?.blockerUid!==from||edge.blockedUid!==to||edge.blocked!==false)return null;
    }
    const lastActivityAt=thread.readState?.lastMessageAtMillis,clock=now();
    if(!Number.isSafeInteger(lastActivityAt)||lastActivityAt<0||!Number.isSafeInteger(clock)||lastActivityAt>clock||
       clock-lastActivityAt>=RETENTION_V1.chat||
       await allowRetainedThread(tx,{kind,threadId,revision:expectedRevision,viewerUid:uid,
        peerUid:other,requestId:authority.requestId,lastActivityAt},context)!==true)return null;
    context.checkpoint();
    return {thread,other,authority,uid,product,lastActivityAt};
 }
 const read=(input,{credential,signal}={})=>{
  const request=copyRecord(input,['kind','threadId','expectedRevision','afterSequence','limit']);
  if(!request||!['product','provider'].includes(request.kind)||!safeId(request.threadId)||
     !Number.isSafeInteger(request.expectedRevision)||request.expectedRevision<1||request.expectedRevision>9999||
     !Number.isSafeInteger(request.afterSequence)||request.afterSequence<0||request.afterSequence>=request.expectedRevision||
     !Number.isSafeInteger(request.limit)||request.limit<1||request.limit>20)
   return Promise.resolve({ok:false,code:'INVALID_REQUEST'});
  return runVerifiedOperation({authenticate,credential,signal,now,timeoutMs,
   run:context=>sdk.runTransaction(db,async tx=>{
    const {kind,threadId,expectedRevision,afterSequence,limit}=request;
    const authorized=await authorize(tx,request,context);
    if(!authorized)return {ok:false,code:'DENIED'};
    const {thread,other,authority,uid,product}=authorized;
    const messages=[],throughSequence=Math.min(expectedRevision,afterSequence+limit);
    const facts=product?productMessageFacts:providerMessageFacts,visible=product?productMessageVisible:providerMessageVisible;
    const alias=authority.state==='anonymized'?anonymizeSharedChatParticipant({participantUid:other},other):null;
    for(let n=afterSequence+1;n<=throughSequence;n++){
     const message=await lookup(tx,kind+'Messages',hash([threadId,n]));
     const data=facts(message,thread);
     if(!data||data.sequence!==n)return unavailable();
     if(visible(message,thread,uid))
      messages.push({sequence:n,sender:data.senderUid===uid?'self':'peer',text:message.text,
       ...(data.senderUid===other&&alias?alias:{})});
    }
    context.checkpoint();
    return {ok:true,messages,throughSequence,hasMore:throughSequence<expectedRevision};
   },{maxAttempts:3})});
 };
 // The trusted index supplies a row already scoped to this actor and snapshot.
 return Object.freeze(Object.assign(read,{async authorizeInboxRow(tx,row,context){
  const item=row.item;
  if(row.actorUid!==context.actorUid||row.sourceRevision<1||row.sourceRevision>9999)return false;
  const result=await authorize(tx,{kind:item.kind,threadId:item.threadId,expectedRevision:row.sourceRevision},context);
  return !!result&&result.lastActivityAt===item.lastMessageAtMillis&&
   (result.product?item.providerId===null:result.thread.providerId===item.providerId);
 }}));
}
