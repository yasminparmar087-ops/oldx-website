import test from "node:test";
import assert from "node:assert/strict";
import {createAccountDataRequestHttp} from "../../scripts/account-data-request-http.mjs";
import {createIsolatedAccountDataRequestRepository} from "../../scripts/firebase-account-data-request-repository.mjs";
import {fakeFirestoreSdk} from "../integration/fake-firestore-sdk.mjs";
import {
  bindRequestOwner,
  validateDataRequest,
  transitionDataRequest,
  evaluateExportReadiness,
  canExposeExportReference,
  deletionCanComplete,
  isRequestRetryDuplicate,
} from "../../scripts/data-request-policy.mjs";

test("request owner is always derived from verified identity", () => {
  assert.deepEqual(bindRequestOwner("user_A"), { ok: true, uid: "user_A" });
  assert.equal(bindRequestOwner("user_A", "user_B").code, "FORBIDDEN");
  assert.equal(bindRequestOwner("", "user_A").code, "UNAUTHENTICATED");
});

test("only export or deletion requests with opaque idempotency keys are accepted", () => {
  const key = "synthetic_idempotency_001";
  assert.deepEqual(validateDataRequest({ type: "export", idempotencyKey: key }), {
    ok: true, type: "export", idempotencyKey: key,
  });
  for (const input of [
    null, {}, { type: "admin", idempotencyKey: key },
    { type: "deletion", idempotencyKey: "short" },
    { type: "export", idempotencyKey: key, uid: "victim" },
    { type: "export", idempotencyKey: key, requestedAt: "client-time" },
  ]) assert.equal(validateDataRequest(input).ok, false);
});

test("request lifecycle permits only explicit safe transitions", () => {
  assert.deepEqual(transitionDataRequest("received", "processing"), {
    ok: true, state: "processing",
  });
  assert.equal(transitionDataRequest("completed", "processing").code, "INVALID_TRANSITION");
  assert.equal(transitionDataRequest("unknown", "completed").ok, false);
});

test("export is not ready until all privacy and completeness gates pass", () => {
  const base = {
    ownerMatches: true, allPagesComplete: true, privateMediaResolved: true,
    sharedDataRedacted: true, retentionReviewed: true, expiresAt: 2000, now: 1000,
  };
  assert.deepEqual(evaluateExportReadiness(base), { ok: true });
  for (const key of ["ownerMatches", "allPagesComplete", "privateMediaResolved",
    "sharedDataRedacted", "retentionReviewed"]) {
    assert.equal(evaluateExportReadiness({ ...base, [key]: false }).code, "EXPORT_NOT_READY");
  }
  assert.equal(evaluateExportReadiness({ ...base, expiresAt: 1000 }).ok, false);
});

test("export reference is private, owner-bound, completed, and unexpired", () => {
  const base = { ownerMatches: true, status: "completed", expiresAt: 3000,
    now: 2000, reference: "opaque-reference-123456" };
  assert.equal(canExposeExportReference(base), true);
  assert.equal(canExposeExportReference({ ...base, ownerMatches: false }), false);
  assert.equal(canExposeExportReference({ ...base, status: "processing" }), false);
  assert.equal(canExposeExportReference({ ...base, expiresAt: 2000 }), false);
  assert.equal(canExposeExportReference({ ...base, reference: "tiny" }), false);
});

test("deletion cannot complete with unresolved shared data or external media", () => {
  const base = {
    mandatorySteps: ["userData", "ownedListings", "chatPrivacy", "mediaScan"],
    completedSteps: ["userData", "ownedListings", "chatPrivacy", "mediaScan"],
    unresolvedSharedData: false, externalMediaPending: false,
    retentionExceptionReviewed: true,
  };
  assert.equal(deletionCanComplete(base).canComplete, true);
  assert.equal(deletionCanComplete({ ...base, unresolvedSharedData: true }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, externalMediaPending: true }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, retentionExceptionReviewed: false }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, completedSteps: ["userData"] }).canComplete, false);
});

test("duplicate request retries are detected without storing raw request keys", () => {
  assert.equal(isRequestRetryDuplicate("hash_A", "hash_A"), true);
  assert.equal(isRequestRetryDuplicate("hash_A", "hash_B"), false);
  assert.equal(isRequestRetryDuplicate("", ""), false);
});

test("account data intake requires verified fresh credentials and persists one owner-scoped request", async () => {
  const fixture=fakeFirestoreSdk(),schema={requests:'testOldxDataRequests',active:'testOldxDataActive',audits:'testOldxDataAudits'};
  let fresh=false,rateAllowed=true,loseCommit=false;
  const sdk={...fixture.sdk,async runTransaction(...args){
    const before=fixture.commits,result=await fixture.sdk.runTransaction(...args);
    if(loseCommit&&fixture.commits>before){loseCommit=false;throw new Error('Lost response');}
    return result;
  }};
  const config={
    verifyFirebaseToken:(token,{checkRevoked})=>{
      assert.equal(checkRevoked,true);
      const uid=token.split('.')[0];
      return ['owner','other'].includes(uid)?{uid,authTime:100}:null;
    },
    verifyStepUp:({identity})=>fresh&&identity.authTime===100,
    consumeRateLimit:()=>({allowed:rateAllowed}),
    createRepository:context=>createIsolatedAccountDataRequestRepository({...context,enabled:true,
      firestore:fixture.db,sdk,schema,cursorKey:new Uint8Array(32).fill(8),policyVersion:'v1'}),
  };
  const http=createAccountDataRequestHttp({...config,enabled:true});
  const headers=uid=>({authorization:'Bearer '+uid+'.fixture.token','content-type':'application/json'});
  const submit=(uid,type,idempotencyKey,extra={})=>http.handle('create',{
    method:'POST',headers:headers(uid),body:JSON.stringify({type,idempotencyKey,...extra})
  });
  const get=(uid,requestId)=>http.handle('get',{method:'GET',headers:headers(uid),query:''},{requestId});
  const list=(uid,query)=>http.handle('list',{method:'GET',headers:headers(uid),query});
  const key='synthetic_delete_request';
  assert.equal((await createAccountDataRequestHttp(config).handle('create',{})).status,503);
  assert.equal((await submit('owner','deletion',key)).body.error.code,'STEP_UP_REQUIRED');
  fresh=true;
  assert.equal((await submit('revoked','deletion',key)).status,401);
  assert.equal((await submit('owner','deletion',key,{uid:'other'})).status,400);
  rateAllowed=false;assert.equal((await submit('owner','deletion',key)).status,429);rateAllowed=true;
  assert.equal(fixture.commits,0);
  loseCommit=true;
  const uncertain=await submit('owner','deletion',key);
  assert.equal(uncertain.body.error.code,'OUTCOME_UNKNOWN');
  assert.equal(uncertain.body.retrySameRequest,true);
  const [a,b]=await Promise.all([submit('owner','deletion',key),submit('owner','deletion',key)]);
  assert.equal(a.status,202);assert.deepEqual(a.body,b.body);assert.equal(fixture.commits,1);
  const {requestId}=a.body.request;
  assert.deepEqual(a.body.request,{requestId,type:'deletion',status:'received'});
  assert.equal((await submit('owner','deletion','another_deletion_key')).body.error.code,'REQUEST_PENDING');
  assert.equal((await submit('owner','export',key)).body.error.code,'IDEMPOTENCY_CONFLICT');
  assert.equal((await get('other',requestId)).status,404);
  fixture.seed(schema.requests,requestId,{...fixture.get(schema.requests,requestId),resultRef:'private/path',failureCode:'private'});
  const owned=await get('owner',requestId);
  assert.deepEqual(owned.body,a.body);
  assert.equal(owned.headers['Cache-Control'],'private, no-store');
  const sameKeyOther=await submit('other','deletion',key);
  assert.notEqual(sameKeyOther.body.request.requestId,requestId);
  const exportKey='synthetic_export_request';
  fixture.failCommit=true;
  const failed=await submit('owner','export',exportKey);
  assert.equal(failed.body.error.code,'OUTCOME_UNKNOWN');
  fixture.failCommit=false;
  assert.equal((await submit('owner','export',exportKey)).status,202);
  assert.equal([...fixture.snapshot().keys()].filter(path=>path.startsWith(schema.audits+'/')).length,3);
  assert.doesNotMatch(JSON.stringify([...fixture.snapshot().values()]),/synthetic_delete_request|synthetic_export_request/);
  const first=await list('owner','pageSize=1');
  assert.equal(first.body.items.length,1);
  const next=first.body.nextCursor;
  assert.ok(next);
  const second=await list('owner','pageSize=1&cursor='+encodeURIComponent(next));
  assert.notEqual(second.body.items[0].requestId,first.body.items[0].requestId);
  assert.equal((await list('other','pageSize=1&cursor='+encodeURIComponent(next))).body.error.code,'CURSOR_INVALID');
  assert.equal((await list('owner','pageSize=2&cursor='+encodeURIComponent(next))).body.error.code,'CURSOR_INVALID');
  assert.equal((await list('owner','uid=other')).status,400);
});

test('Privacy V1 worker resumes deletion, enforces cancellation and verifies private export retrieval',async()=>{
 const {createPrivacyProcessingWorker}=await import('../../scripts/privacy-processing-worker.mjs');
 const {DELETION_CANCEL_MS,EXPORT_ACCESS_MS,EXPORT_ARTIFACT_MS}=await import('../../scripts/privacy-processing-policy.mjs');
 const f=fakeFirestoreSdk(),schema={requests:'testOldxPrivacyRequests',active:'testOldxPrivacyActive',audits:'testOldxPrivacyAudits'};
 let clock=100000,approved=true,referenced=true,fresh=true,durable=false;
 const now=()=>clock,events=[],artifacts=new Map();
 const restriction=uid=>f.sdk.doc(f.db,'testOldxPrivacyControls',uid);
 const workerAuth=credential=>credential==='private-worker'?{uid:'worker'}:null;
 const processing={enabled:true,workerUid:'worker',leaseMs:2000,maxExportBytes:2048,authenticateWorker:workerAuth,
  allowStep:()=>approved,
  prepareRestriction(tx,scope){return {publicListingsHidden:true,publicContactHidden:true,ordinaryWritesBlocked:true,commit:()=>tx.set(restriction(scope.uid),{...scope,hidden:true,writesBlocked:true})};},
  async prepareCancellation(tx,scope){
   const row=(await tx.get(restriction(scope.uid))).data();
   return row?.requestId===scope.requestId?{requestBound:true,commit:()=>tx.delete(restriction(scope.uid))}:null;
  },
  readExport:({artifact})=>artifacts.get(artifact.reference)?.bytes};
 const repository=authenticate=>createIsolatedAccountDataRequestRepository({enabled:true,firestore:f.db,sdk:f.sdk,
  schema,authenticate,processing,cursorKey:new Uint8Array(32).fill(8),policyVersion:'v1',now});
 const http=createAccountDataRequestHttp({enabled:true,processingEnabled:true,maxExportBytes:2048,now,
  verifyFirebaseToken:(token,{checkRevoked})=>{assert.equal(checkRevoked,true);return {uid:token.split('.')[0]};},
  verifyStepUp:()=>fresh,consumeRateLimit:()=>({allowed:true}),createRepository:({authenticate})=>repository(authenticate)});
 const call=(op,uid,requestId,body)=>http.handle(op,{
  method:['create','cancel'].includes(op)?'POST':'GET',
  headers:{authorization:'Bearer '+uid+'.fixture.token','content-type':'application/json'},
  ...(['create','cancel'].includes(op)?{body:body??''}:{query:''})
 },{requestId});
 const create=(uid,type,idempotencyKey)=>call('create',uid,null,JSON.stringify({type,idempotencyKey}));
 const first=await create('owner','deletion','approved_request_one');
 assert.equal(first.status,202);
 const firstId=first.body.request.requestId;
 assert.equal(f.get('testOldxPrivacyControls','owner').hidden,true);
 assert.equal(f.get('testOldxPrivacyControls','owner').writesBlocked,true);
 assert.equal((await create('owner','deletion','approved_request_one')).body.request.requestId,firstId);
 assert.equal((await call('cancel','other',firstId)).status,404);
 clock+=DELETION_CANCEL_MS-1;
 assert.equal((await call('cancel','owner',firstId)).body.request.status,'cancelled');
 assert.equal(f.get('testOldxPrivacyControls','owner'),null);
 assert.equal((await call('cancel','owner',firstId)).status,200);
 const second=await create('owner','deletion','approved_request_two');
 const secondId=second.body.request.requestId;
 const ports={
  eraseOwnedPage({cursor}){events.push('owned');return {done:!!cursor,nextCursor:cursor?null:'opaque_page_cursor_one',
   ownershipVerified:true,retentionReviewed:true};},
  anonymizeChatPage(_input,_context,project){
   assert.deepEqual(project({participantUid:'owner',privateEmail:'hidden'}),{displayName:'Deleted User'});
   assert.equal(project({participantUid:'other'}),null);
   events.push('chat');
   return {done:true,nextCursor:null,participantAccessPreserved:true,evidenceUnchanged:true};
  },
  readMediaPage:()=>({inventoryVerified:true,done:true,nextCursor:null,items:[{
   assetId:'asset',providerId:'storage',generation:'1',ownerUid:'owner',
   ownershipVerified:true,referencesVerified:true,validReferences:Number(referenced),guardedDelete:true,hold:null}]}),
  deleteVerifiedMedia(scope){
   events.push('media');
   assert.equal(scope.generation,'1');
   return {guardVerified:true,absenceVerified:true,idempotencyKey:scope.idempotencyKey};
  },
  reconcileDeletion(){
   durable=true;
   events.push('reconcile');
   return {inventoryComplete:true,sharedDataResolved:true,mediaResolved:true,retentionReviewed:true,recoveryStateDurable:true};
  },
  deleteAuth(scope){
   assert.equal(durable,true);
   events.push('auth');
   return {uid:scope.uid,idempotencyKey:scope.idempotencyKey,absenceVerified:true};
  },
  readExportPage:({section})=>({ownerMatches:true,sharedDataRedacted:true,privateMediaResolved:true,
   retentionReviewed:true,nextCursor:null,rows:[{title:section,thirdPartyPrivate:'secret'}]}),
  writePrivateExport(scope){
   assert.equal(scope.deleteAt-scope.createdAt,EXPORT_ARTIFACT_MS);
   const reference='private_artifact_reference';
   artifacts.set(reference,scope);
   return {...scope,reference,private:true,expiryEnforced:true,byteLength:scope.bytes.byteLength};
  }
 };
 const options={enabled:true,jobs:repository(()=>null),ports,authenticateWorker:workerAuth,workerUid:'worker',
  fieldMap:{profile:['title'],products:['title'],store:['title'],providers:['title'],chat:['title']},
  maxExportRows:50,maxExportBytes:2048,now};
 const run=key=>createPrivacyProcessingWorker(options).run(key,{credential:'private-worker'});
 assert.equal((await createPrivacyProcessingWorker().run(secondId)).code,'UNAVAILABLE');
 assert.equal((await run(secondId)).code,'CANCELLATION_OPEN');
 clock+=DELETION_CANCEL_MS;
 assert.equal((await call('cancel','owner',secondId)).body.error.code,'CANCELLATION_CLOSED');
 approved=false;
 assert.equal((await run(secondId)).code,'REVIEW_REQUIRED');
 assert.deepEqual(events,[]);
 approved=true;
 assert.equal((await run(secondId)).status,'processing');
 assert.equal((await run(secondId)).status,'processing');
 assert.equal((await run(secondId)).status,'processing');
 assert.equal((await run(secondId)).code,'REVIEW_REQUIRED');
 assert.deepEqual(events,['owned','owned','chat']);
 referenced=false;
 assert.equal((await run(secondId)).code,'BUSY');
 clock+=2000;
 for(const expected of ['processing','processing','completed'])
  assert.equal((await run(secondId)).status,expected);
 assert.deepEqual(events,['owned','owned','chat','media','reconcile','auth']);
 assert.equal((await run(secondId)).code,'NOT_FOUND');

 const requested=await create('owner','export','approved_export_one');
 const exportId=requested.body.request.requestId;
 assert.equal((await run(exportId)).status,'completed');
 assert.equal((await call('download','other',exportId)).status,404);
 fresh=false;
 assert.equal((await call('download','owner',exportId)).status,403);
 fresh=true;
 const download=await call('download','owner',exportId);
 assert.equal(download.status,200);
 assert.match(download.headers['Content-Disposition'],/attachment/);
 assert.deepEqual(JSON.parse(Buffer.from(download.body)).chat,[{title:'chat'}]);
 assert.equal(Buffer.from(download.body).includes('thirdPartyPrivate'),false);
 clock+=EXPORT_ACCESS_MS;
 assert.equal((await call('download','owner',exportId)).status,404);
 const audits=[...f.snapshot().entries()].filter(([path])=>path.startsWith(schema.audits+'/')).map(([,value])=>value);
 assert.ok(audits.some(event=>event.action==='export_access'));
 assert.doesNotMatch(JSON.stringify(audits),/private_artifact_reference|opaque_page_cursor_one|approved_request_two/);
});

test('retention enforces the approved trigger and preserves holds until an authorized release',async()=>{
 const {RETENTION_V1,RETENTION_TRIGGERS_V1,retentionDecision}=await import('../../scripts/privacy-processing-policy.mjs');
 const {createPrivacyRetentionProcessor,createPrivacyLegalHoldService}=await import('../../scripts/privacy-processing-worker.mjs');
 const day=86400000;
 assert.deepEqual(Object.fromEntries(Object.entries(RETENTION_V1).map(([k,v])=>[k,v===null?null:v/day])),{
  profile:null,savedAds:null,registration:180,product:90,draft:30,chat:365,presence:1,
  audit:365,caseEvidence:365,exportArtifact:7});
 const f=fakeFirestoreSdk(),ref=f.sdk.doc(f.db,'testOldxPrivacyInventory','draft1');
 const record={dataClass:'draft',recordId:'draft1',trigger:RETENTION_TRIGGERS_V1.draft,triggerAt:10,custodyReviewed:true};
 f.seed('testOldxPrivacyInventory','draft1',record);
 let clock=30*day+9;
 const now=()=>clock;
 assert.equal(retentionDecision({record,hold:null,now:clock}),'KEEP');
 assert.equal(retentionDecision({record:{...record,trigger:'creation'},hold:null,now:clock+day}),'REVIEW');
 assert.equal(retentionDecision({record:{...record,dataClass:'backup'},hold:null,now:clock+day}),'REVIEW');
 const holdRef=f.sdk.doc(f.db,'testOldxPrivacyHold','draft1');
 const transaction=fn=>f.sdk.runTransaction(f.db,fn,{maxAttempts:3});
 const readHold=async tx=>(await tx.get(holdRef)).data()??null;
 const appendAudit=(tx,event)=>tx.set(f.sdk.doc(f.db,'testOldxPrivacyAudit',event.action),event);
 const holdService=createPrivacyLegalHoldService({enabled:true,now,transaction,readHold,appendAudit,
  authenticateApprover:credential=>({uid:credential}),
  authorizeHold:(_tx,scope)=>scope.approver==='hold-owner'&&scope.recordId==='draft1',
  writeHold:(tx,_scope,value)=>value?tx.set(holdRef,value):tx.delete(holdRef)});
 const process=createPrivacyRetentionProcessor({enabled:true,now,transaction,readHold,appendAudit,
  authenticateWorker:credential=>({uid:credential}),workerUid:'worker',
  readCandidate:async tx=>(await tx.get(ref)).data(),
  prepareExpiry:tx=>({commit:()=>tx.delete(ref)})});
 const command={action:'place',holdId:'hold1',dataClass:'draft',recordId:'draft1',reasonCode:'legal',
  reviewAt:clock+day,expiresAt:clock+2*day};
 assert.equal((await holdService(command,{credential:'ordinary'})).code,'DENIED');
 assert.equal((await holdService(command,{credential:'hold-owner'})).ok,true);
 clock++;
 assert.equal((await process('draft1',{credential:'worker'})).status,'HOLD');
 clock+=2*day;
 assert.equal((await process('draft1',{credential:'worker'})).status,'REVIEW');
 assert.equal((await holdService({...command,action:'release'},{credential:'hold-owner'})).ok,true);
 assert.equal((await process('draft1',{credential:'worker'})).status,'EXPIRED');
 assert.equal(f.get('testOldxPrivacyInventory','draft1'),null);
 assert.deepEqual([...f.snapshot().keys()].filter(key=>key.startsWith('testOldxPrivacyAudit/')).sort(),[
  'testOldxPrivacyAudit/expired','testOldxPrivacyAudit/hold_placed','testOldxPrivacyAudit/hold_released']);
});

test('privacy repository adapters restrict, restore and anonymize without rewriting canonical records',async()=>{
 const {createHash}=await import('node:crypto');
 const {createIsolatedPrivacyRestrictionAdapters,createIsolatedRetainedChatReader}=
  await import('../../scripts/privacy-repository-adapters.mjs');
 const {createIsolatedMarketplaceRepository,MARKETPLACE_TEST_SCHEMA:market}=
  await import('../../scripts/firebase-marketplace-repository.mjs');
 const {PRODUCT_CONVERSATION_TEST_SCHEMA:chat}=await import('../../scripts/firebase-product-conversation-repository.mjs');
 const f=fakeFirestoreSdk(),sdk=f.sdk,db=f.db,owner='seller',buyer='buyer';
 const actors={marketplace:market.actors,provider:'testOldxPrivacyProviderActors',productChat:chat.actors};
 const auditCollection='testOldxPrivacyProjectionAudit';
 const schema={requests:'testOldxPrivacyV1Requests',active:'testOldxPrivacyV1Active',audits:'testOldxPrivacyV1Audits'};
 let time=2*86400000,allowFreeze=false,allowShared=false;
 const now=()=>time;
 for(const path of Object.values(actors))
  f.seed(path,owner,{uid:owner,canWrite:true,canPublish:true,canInteract:true,suspended:false});
 f.seed(chat.actors,buyer,{uid:buyer,canInteract:true,suspended:false});
 f.seed(actors.provider,buyer,{uid:buyer,canEnquire:true,suspended:false});
 f.seed(market.generations,'current',{value:0});
 const auth=credential=>({uid:credential??owner});
 const listing=createIsolatedMarketplaceRepository({enabled:true,firestore:db,sdk,schema:market,now,
  authenticate:auth,allocateId:()=> 'listing'});
 const profile={title:'Listing',description:'Description',category:'cars',locationLabel:'Broad area',
  basePrice:10,isSold:false,storeId:null,photos:[]};
 const publish=await listing.save('product',{requestId:'publish',id:null,expectedRevision:0,publication:'publish',profile});
 assert.equal(publish.ok,true);
 const adapters=createIsolatedPrivacyRestrictionAdapters({enabled:true,firestore:db,sdk,actorCollections:actors,
  auditCollection,now,verifyWriteBoundary:()=>allowFreeze,authorizeSharedStep:()=>allowShared});
 const repo=createIsolatedAccountDataRequestRepository({enabled:true,firestore:db,sdk,schema,now,authenticate:auth,
  cursorKey:new Uint8Array(32),policyVersion:'v1',processing:{...adapters,enabled:true,maxExportBytes:4096,readExport:()=>null}});
 const intake=key=>repo.create({type:'deletion',idempotencyKey:key});
 assert.equal((await intake('verified_account_first')).code,'UNAVAILABLE');
 assert.equal(f.get(market.actors,owner).privacyRestriction,undefined);
 allowFreeze=true;
 const first=(await intake('verified_account_first')).request.requestId;
 assert.ok(Object.values(actors).every(path=>f.get(path,owner).privacyRestriction.requestId===first));
 assert.equal((await listing.detail({kind:'product',id:'listing'})).ok,false);
 assert.equal((await listing.save('product',{requestId:'edit',id:'listing',expectedRevision:1,publication:'draft',profile})).code,'DENIED');
 assert.equal(f.get(market.publicViews,'product_listing').title,'Listing');
 f.seed(market.actors,owner,{...f.get(market.actors,owner),canPublish:false});
 assert.equal((await repo.cancel({requestId:first},{credential:buyer})).code,'NOT_FOUND');
 assert.equal((await repo.cancel({requestId:first})).request.status,'cancelled');
 assert.ok(Object.values(actors).every(path=>f.get(path,owner).privacyRestriction===undefined));
 assert.equal(f.get(market.actors,owner).canPublish,false);
 assert.equal((await listing.detail({kind:'product',id:'listing'})).ok,true);

 const second=(await intake('verified_account_second')).request.requestId;
 time+=86400000;
 const scope={uid:owner,requestId:second,step:'sharedChat',cursor:null,leaseUntil:time+5000};
 assert.equal(await adapters.anonymizeChatPage(scope,{checkpoint(){}}),null);
 allowShared=true;
 const chatSchema={productActors:chat.actors,productThreads:chat.threads,productMessages:chat.messages,
  productBlocks:chat.blocks,providerActors:actors.provider,providerThreads:'testOldxPrivacyProviderThreads',
  providerMessages:'testOldxPrivacyProviderMessages',providerBlocks:'testOldxPrivacyProviderBlocks',
  enquiries:'testOldxPrivacyEnquiries'};
 const hash=parts=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
 const productThread=hash(['listing',buyer,owner]),providerThread='enquiry';
 const productMessage={threadId:productThread,sequence:1,senderUid:owner,text:'Product history'};
 const providerMessage={providerId:'provider',enquiryId:providerThread,sequence:1,senderUid:owner,text:'Provider history'};
 f.seed(chat.threads,productThread,{id:productThread,productId:'listing',buyerUid:buyer,sellerUid:owner,
  revision:1,messageCount:1,readState:{lastMessageAtMillis:time}});
 f.seed(chat.messages,hash([productThread,1]),productMessage);
 f.seed(chatSchema.providerThreads,providerThread,{providerId:'provider',enquiryId:providerThread,buyerUid:buyer,
  providerUid:owner,service:'repair',revision:1,readState:{lastMessageAtMillis:time}});
 f.seed(chatSchema.enquiries,providerThread,{id:providerThread,providerId:'provider',buyerUid:buyer,providerUid:owner,service:'repair'});
 f.seed(chatSchema.providerMessages,hash([providerThread,1]),providerMessage);
 for(const path of [chat.blocks,chatSchema.providerBlocks])
  for(const [from,to] of [[owner,buyer],[buyer,owner]])
   f.seed(path,hash([from,to]),{blockerUid:from,blockedUid:to,blocked:false});
 const read=createIsolatedRetainedChatReader({enabled:true,firestore:db,sdk,schema:chatSchema,now,authenticate:auth,
  allowRetainedThread:(_tx,access)=>access.viewerUid===buyer&&access.peerUid===owner&&access.requestId===second});
 assert.equal((await adapters.anonymizeChatPage(scope,{checkpoint(){}})).evidenceUnchanged,true);
 const commits=f.commits;
 assert.equal((await adapters.anonymizeChatPage(scope,{checkpoint(){}})).done,true);
 assert.equal(f.commits,commits);
 for(const [kind,threadId,text] of [['product',productThread,'Product history'],['provider',providerThread,'Provider history']]){
  const request={kind,threadId,expectedRevision:1,afterSequence:0,limit:20};
  assert.deepEqual((await read(request,{credential:buyer})).messages,[
   {sequence:1,sender:'peer',text,displayName:'Deleted User'}]);
  assert.equal((await read(request,{credential:owner})).code,'DENIED');
  assert.equal((await read(request,{credential:'stranger'})).code,'DENIED');
 }
 assert.deepEqual(f.get(chat.messages,hash([productThread,1])),productMessage);
 assert.deepEqual(f.get(chatSchema.providerMessages,hash([providerThread,1])),providerMessage);
 assert.equal((await repo.cancel({requestId:second})).code,'CANCELLATION_CLOSED');
 time+=365*86400000;
 assert.equal((await read({kind:'product',threadId:productThread,expectedRevision:1,afterSequence:0,limit:20},
  {credential:buyer})).code,'DENIED');
});

test('retained history crosses the private HTTP and Firebase session transport with a fixed allowlist',async()=>{
 const {createAccountDataRequestFetchHandler}=await import('../../scripts/account-data-request-http.mjs');
 const {createFirebaseMarketplaceHttpIntegration}=await import('../../features/marketplace/firebase-integration.mjs');
 let calls=[],notify,release,started,malformed=false;
 const subject={uid:'survivor',getIdToken:()=> 'survivor.fixture.token'};
 const auth={app:{options:{projectId:'oldx-staging'}},currentUser:subject,
  onIdTokenChanged(fn){notify=fn;fn(subject);return ()=>{};}};
 const serve=createAccountDataRequestFetchHandler({enabled:true,processingEnabled:true,
  verifyFirebaseToken(token,options){
   assert.equal(options.checkRevoked,true);
   return token==='survivor.fixture.token'?{uid:'survivor'}:null;
  },
  consumeRateLimit:scope=>{calls.push(scope);return {allowed:true};},
  createRepository:()=>{throw Error('Retained history accesses no request record');},
  createRetainedReader:({authenticate})=>async input=>{
   assert.equal(authenticate().uid,'survivor');
   if(input.threadId==='foreign')return {ok:false,code:'DENIED'};
   if(input.threadId==='late')await new Promise(resolve=>{release=resolve;started();});
   return {ok:true,messages:[{sequence:1,sender:'peer',text:'Retained',
    displayName:'Deleted User',...(malformed?{uid:'must-not-escape'}:{})}],throughSequence:1,hasMore:false};
  }});
 const bridge=createFirebaseMarketplaceHttpIntegration({enabled:true,auth,origin:'https://trusted.example',
  makeSessionId:()=> 'private-session',
  fetchRequest:(url,init)=>{
   assert.equal(new URL(url).pathname,'/api/v1/me/retained-history');
   assert.equal(init.credentials,'omit');
   assert.equal(init.redirect,'error');
   assert.equal(init.cache,'no-store');
   return serve(new Request(url,init));
  },accountDataRequests:{enabled:true,processingEnabled:true,reauthenticate:()=>false}});
 const read=input=>bridge.accountDataRequests.readRetainedHistory({
  kind:'product',threadId:'thread',expectedRevision:1,afterSequence:0,limit:20,...input});
 assert.equal((await createAccountDataRequestFetchHandler()(new Request('https://trusted.example/api/v1/me/retained-history'))).status,503);
 const response=await read();
 assert.equal(response.status,200);
 assert.deepEqual(response.body.messages,[{sequence:1,sender:'peer',text:'Retained',displayName:'Deleted User'}]);
 assert.deepEqual(calls,[{actorUid:'survivor',operation:'accountDataRequests.retainedHistory'}]);
 assert.equal((await read({threadId:'foreign'})).status,404);
 assert.equal((await read({limit:21})).status,400);
 assert.equal((await read({uid:'victim'})).status,503);
 malformed=true;
 assert.equal((await read()).status,503);
 malformed=false;
 const began=new Promise(resolve=>{started=resolve;});
 const pending=read({threadId:'late'});
 await began;
 auth.currentUser=null;notify(null);release();
 const cancelled=await pending;
 assert.equal(cancelled.status,503);
 assert.equal(cancelled.body.ok,false);
 assert.equal((await serve(new Request('https://trusted.example/api/v1/me/data-requests/worker'))).status,404);
 bridge.destroy();
});

test('retained Inbox requires canonical authority and suppresses stale identity and preview',async()=>{
 const {createHash}=await import('node:crypto');
 const {createIsolatedRetainedChatReader}=await import('../../scripts/privacy-repository-adapters.mjs');
 const {createIsolatedTrustedInboxIndex,INBOX_INDEX_TEST_SCHEMA}=await import('../../scripts/trusted-inbox-index.mjs');
 const {createProviderDiscoveryCursorCodec}=await import('../../scripts/provider-discovery-cursor.mjs');
 const {db,sdk,seed}=fakeFirestoreSdk();
 const schema=Object.fromEntries(['productActors','productThreads','productMessages','productBlocks',
  'providerActors','providerThreads','providerMessages','providerBlocks','enquiries'].map(k=>[k,'testOldxRetained'+k]));
 const hash=parts=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
 const threadId=hash(['listing','buyer','seller']);
 const now=()=>2000;
 let approved=false,actor='buyer';
 const authenticate=()=>({uid:actor});
 const reader=createIsolatedRetainedChatReader({enabled:true,firestore:db,sdk,schema,now,authenticate,
  allowRetainedThread:(_tx,scope)=>approved&&scope.viewerUid==='buyer'&&scope.peerUid==='seller'});
 const codec=createProviderDiscoveryCursorCodec({key:new Uint8Array(32).fill(37),now});
 const index=createIsolatedTrustedInboxIndex({enabled:true,firestore:db,sdk,schema:INBOX_INDEX_TEST_SCHEMA,
  ...codec,now,authenticate,authenticateMaintenance:()=>({uid:'worker'}),
  verifyInventory:()=>({complete:true,empty:true,epoch:'epoch1',threadCount:0}),
  authorizeIndex:()=>true,authorizeRow:()=>false,authorizeRetainedRow:reader.authorizeInboxRow});
 assert.equal((await index.initialize({actorUid:'buyer'})).status,'initialized');
 const item={kind:'product',threadId,providerId:null,title:'private former display name',preview:'private cached preview',
  unreadCount:1,readSequence:0,lastSequence:1,lastMessageAtMillis:1000};
 await sdk.runTransaction(db,async tx=>{
  const commit=await index.stage(tx,[{actorUid:'buyer',item,visible:true,sourceRevision:1,mode:'canonical'}]);
  commit();
 },{maxAttempts:3});
 const seedThread=revision=>seed(schema.productThreads,threadId,{id:threadId,productId:'listing',buyerUid:'buyer',
  sellerUid:'seller',revision,messageCount:revision,readState:{lastMessageAtMillis:1000}});
 seedThread(1);
 seed(schema.productActors,'buyer',{uid:'buyer',suspended:false,canInteract:true});
 seed(schema.productActors,'seller',{uid:'seller',privacyRestriction:{requestId:'a'.repeat(64),state:'anonymized'}});
 for(const [from,to] of [['buyer','seller'],['seller','buyer']])
  seed(schema.productBlocks,hash([from,to]),{blockerUid:from,blockedUid:to,blocked:false});
 const page=()=>index.page({limit:20,cursor:null,snapshotId:null});
 assert.equal((await page()).code,'INDEX_UNAVAILABLE');
 approved=true;
 const result=await page();
 assert.deepEqual(result.items,[{...item,title:'Retained history',preview:'',retained:true}]);
 assert.equal(result.totalUnread,1);
 seedThread(2);
 assert.equal((await page()).code,'INDEX_UNAVAILABLE');
 seedThread(1);
 actor='stranger';
 assert.equal((await page()).code,'INDEX_UNAVAILABLE');
});
