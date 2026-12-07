import test from 'node:test';
import assert from 'node:assert/strict';
import {initializeApp,deleteApp} from 'firebase-admin/app';
import {getFirestore,FieldValue} from 'firebase-admin/firestore';
import {getAuth} from 'firebase-admin/auth';
import {initializeApp as webApp,deleteApp as deleteWebApp} from 'firebase/app';
import {getAuth as webAuth,connectAuthEmulator,signInWithEmailAndPassword} from 'firebase/auth';
import {rehearsalFixture} from '../integration/private-rehearsal-fixture.mjs';
import {createRehearsalLifecycleApprovalVerifier} from '../../scripts/c2-h2-lifecycle-approval.mjs';
import {createC2H2LifecycleStageLedger,lifecycleRecordId} from '../../scripts/c2-h2-lifecycle-stage-ledger.mjs';
import {createEmulatorMarketplaceBinding,STAGING_MARKETPLACE_COLLECTIONS as c,STAGING_RATE_COLLECTION}
 from '../../scripts/staging-marketplace-context.mjs';
import {createEmulatorMarketplaceRuntime} from '../../functions/staging-marketplace/runtime.mjs';
import {createStagingMandatoryPhotoPolicy} from '../../scripts/mandatory-photo-policy.mjs';
import {sha} from '../../functions/staging-marketplace/four-role/contract.mjs';

const projectId='demo-oldx-admin-runtime';
test('real rehearsal ledger stop persists across runtimes and denies further namespaced Product writes',async()=>{
 if(process.env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8088'||process.env.FIREBASE_AUTH_EMULATOR_HOST!=='127.0.0.1:9098'||
    process.env.GCLOUD_PROJECT!==projectId)throw Error('Isolated localhost emulators required');
 const app=initializeApp({projectId},'rehearsal-runtime'),db=getFirestore(app),auth=getAuth(app);
 db.settings({host:'127.0.0.1:8088',ssl:false});
 const client=webApp({projectId,apiKey:'fake-api-key'},'rehearsal-runtime-client');
 try{
  const f=rehearsalFixture('emu-rehearsal',Date.now()),seller=f.actors.seller,buyer=f.actors.buyer;
  const users=webAuth(client);
  connectAuthEmulator(users,'http://127.0.0.1:9098',{disableWarnings:true});
  const password='Synthetic-Only-123456';
  const tokens={};
  for(const uid of [seller,buyer]){
   await auth.createUser({uid,email:uid+'@example.test',password});
   tokens[uid]=await (await signInWithEmailAndPassword(users,uid+'@example.test',password)).user.getIdToken();
  }
  const ledgerId=lifecycleRecordId(f.policy);
  const options={projectId,deploymentEnvironment:'preview',adminFirestore:db,adminAuth:auth,FieldValue,
   rehearsalScope:{authority:f.authority,ledgerId},now:f.now};
  const binding=createEmulatorMarketplaceBinding(options);
  const verifyLifecycleApproval=createRehearsalLifecycleApprovalVerifier({authority:f.authority,policy:f.policy});
  const makeLedger=()=>createC2H2LifecycleStageLedger({enabled:true,binding,policy:f.policy,verifyLifecycleApproval,now:f.now});
  const ledger=makeLedger(),item='c2_'+f.policy.runId+'_product';
  await db.collection(c.privateRecords).doc('product_'+item).set({guard:'untouched'});
  await binding.sdk.runTransaction(db,async tx=>{
   tx.set(binding.sdk.doc(db,c.actors,seller),{uid:seller,canWrite:true,canPublish:true,suspended:false});
   tx.set(binding.sdk.doc(db,c.generations,'current'),{value:0});
  },{maxAttempts:3});
  const input={phase:'seller-save',actor:seller,nonceSha256:f.policy.phases[0].nonceSha256,
   requestSha256:sha('request'),sessionSha256:sha('session'),authSha256:sha('auth')};
  const admitted=await ledger.reserve(input);
  assert.equal(admitted.allowed,true);
  assert.equal((await makeLedger().reserve(input)).allowed,false);
  const {reservation}=admitted;
  const makeRuntime=guard=>createEmulatorMarketplaceRuntime({...options,enabled:true,allocateId:()=>item,
   guardTransaction:(tx,target,signal)=>guard.guardTransaction(tx,target,reservation,signal),
   ratePolicy:{windowMs:60000,actorLimit:20,globalLimit:20}});
  const runtime=makeRuntime(ledger);
  const profile={title:'Synthetic item',description:'Offline rehearsal',category:'cars',locationLabel:'Demo',basePrice:1,isSold:false,storeId:null,photos:[]};
  const request=(requestBody,uid)=>({method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+tokens[uid]},body:JSON.stringify(requestBody)});
  const body={kind:'product',requestId:'rehearsal-create',id:null,expectedRevision:0,publication:'draft',profile};
  assert.equal((await runtime.handle('/api/staging/marketplace/save',request(body,buyer))).status,403);
  assert.equal((await runtime.handle('/api/staging/marketplace/save',request(body,seller))).status,200);
  assert.deepEqual((await db.collection(c.privateRecords).doc('product_'+item).get()).data(),{guard:'untouched'});
  const {media}=f.configuration,cMedia=binding.mediaCollections,imageId=media.derivativeId.slice(6),
   photoScope=sha(JSON.stringify(['product',item,null])),moderator='synthetic-fixture-moderator';
  const seedReviewedFixture=processedDigest=>binding.sdk.runTransaction(db,async tx=>{
   tx.set(binding.sdk.doc(db,cMedia.associations,photoScope),{kind:'product',parentId:item,ownerUid:seller,
    service:null,parentRevision:1,visibility:'private',photoRevision:1,imageIds:[imageId]});
   tx.set(binding.sdk.doc(db,cMedia.assets,imageId),{imageId,ownerUid:seller,kind:'product',parentId:item,
    parentRevision:1,service:null,state:'attached',revision:1,references:[photoScope],processedDigest,
    processed:{metadataStripped:true,contentScanned:true,contentType:media.contentType,byteSize:116,width:32,height:24}});
   tx.set(binding.sdk.doc(db,cMedia.reviews,imageId),{imageId,ownerUid:seller,moderatorUid:moderator,
    decision:'approved',assetRevision:1,processedDigest,revision:1});
   tx.set(binding.sdk.doc(db,cMedia.permissions,moderator),{uid:moderator,canModerate:true,suspended:false});
  },{maxAttempts:3});
  const policy=createStagingMandatoryPhotoPolicy({enabled:true,binding});
  const canPublish=()=>binding.sdk.runTransaction(db,tx=>policy.check(tx,{
   kind:'product',parentId:item,ownerUid:seller,parentRevision:1
  }),{maxAttempts:3});
  await seedReviewedFixture(sha('different bytes'));
  assert.equal(await canPublish(),false);
  await seedReviewedFixture(media.sha256);
  assert.equal(await canPublish(),true);

  assert.equal((await ledger.stop({proof:'unsigned'})).allowed,false);
  assert.equal((await ledger.stop({proof:f.stop})).allowed,true);
  const rebuilt=makeLedger();
  assert.equal((await rebuilt.stop({proof:f.stop})).allowed,true);
  assert.equal((await rebuilt.checkActive({reservation})).allowed,false);
  assert.equal((await rebuilt.claimSign({reservation,proofSha256:sha('proof'),bodyHash:sha('request'),
   authHash:sha('auth'),path:'/api/staging/marketplace/save'})).allowed,false);
  const stopped=await makeRuntime(rebuilt).handle('/api/staging/marketplace/save',request({...body,
   requestId:'rehearsal-edit',id:item,expectedRevision:1},seller));
  assert.equal(stopped.status,403);
  assert.equal((await rebuilt.finish({reservation,outcome:'CONFIRMED',responseSha256:sha('result')})).allowed,false);
  const row=(await db.collection(STAGING_RATE_COLLECTION).doc(ledgerId).get()).data();
  assert.equal(row.state,'STOPPED');
  assert.equal(row.stoppedOutcome,'CONFIRMED');
  assert.equal(row.signAttempts,1);
  assert.equal(row.requests,1);
  const namespace='rehearsal_'+sha(f.policy.runId).slice(0,32)+'_';
  assert.equal((await db.collection(c.privateRecords).doc(namespace+'product_'+item).get()).data().revision,1);
 }finally{await deleteWebApp(client);await db.terminate();await deleteApp(app);}
});
