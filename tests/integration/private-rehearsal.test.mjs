import test from 'node:test';
import assert from 'node:assert/strict';
import {rehearsalFixture} from './private-rehearsal-fixture.mjs';
import {activateFourRoleDeclaration,activateRehearsalDeclaration,createFourRoleDeclaration,requireFourRoleAuthority,
 verifyRehearsalAdmission,verifyRehearsalStop,verifyRehearsalCleanup,sha} from '../../functions/staging-marketplace/four-role/contract.mjs';
import {bootstrapFourRole,privateRehearsalEnabled} from '../../functions/staging-marketplace/four-role/bootstrap.mjs';
import {createFourRoleProtocol} from '../../functions/staging-marketplace/four-role/protocol.mjs';

test('rehearsal admission requires distinct signed domains and cannot extend a warm runtime',()=>{
 const f=rehearsalFixture();
 assert.equal(createFourRoleDeclaration(f.declarationOptions),null);
 assert.equal(activateFourRoleDeclaration(f.declaration,{activation:f.activation,now:f.now}),null);
 assert.throws(()=>requireFourRoleAuthority(f.authority));
 assert.equal(createFourRoleProtocol({enabled:true,authority:f.authority,role:'gateway'}),null);
 assert.equal(requireFourRoleAuthority(f.authority,{rehearsal:true}),f.authority);
 for(const change of [{purpose:'oldx.c2.independent.multisign.approval.v1'},{buyerUid:'real-user'},
  {maxRequests:21},{expiresAtMs:f.expiresAtMs+1},{activation:{...f.lifecycle.activation,generation:'033'}},
  {declarationSha256:'a'.repeat(64)}])
  assert.equal(verifyRehearsalAdmission(f.declaration,f.signLifecycle({...f.lifecycle,...change}),f.lifecyclePem,f.now),null);
 assert.equal(activateRehearsalDeclaration(f.declaration,{admission:f.admission,activation:f.activation,
  bytes:Buffer.concat([f.bytes,Buffer.from(' ')]),now:f.now}),null);
 assert.equal(verifyRehearsalStop(f.authority,rehearsalFixture('different').stop),null);
 assert.ok(verifyRehearsalStop(f.authority,f.stop));
 f.setTime(f.expiresAtMs);
 assert.throws(()=>requireFourRoleAuthority(f.authority,{rehearsal:true}));
});

test('bootstrap stays OFF by default and only requests the exact signed generation',async()=>{
 const f=rehearsalFixture(),role='gateway',roles=f.configuration.roles;
 const env={OLDX_H2AH_ENABLED:'true',OLDX_H2AH_PRIVATE_REHEARSAL:'true',OLDX_FIREBASE_ENV:'staging',
  OLDX_FIREBASE_PROJECT_ID:'oldx-staging',K_REVISION:roles.gateway.revision};
 const path='functions/staging-marketplace/four-role/gateway.mjs',evidence={};
 for(let i=0;i<9;i++)evidence['scripts/synthetic-'+i+'.mjs']=sha('fixture');
 evidence[path]=sha('fixture');
 const read=async ref=>String(ref).endsWith('runtime.json')?JSON.stringify({configuration:f.configuration,
  envelope:f.declarationOptions.envelope,controllerPublicKeyPem:f.declarationOptions.controllerPublicKeyPem,
  lifecycleApproval:{publicKeyPem:f.lifecyclePem}}):String(ref).endsWith('.sha256')?f.declarationOptions.controllerSpkiSha256:
  String(ref).endsWith('source-provenance.json')?JSON.stringify({role,sourceRevision:f.configuration.sourceRevision,files:evidence}):'fixture';
 const opts={env,read,now:f.now,rehearsalProof:f.proof};
 for(const blocked of [{}, {...env,OLDX_FIREBASE_PROJECT_ID:'oldx-production'}, {...env,OLDX_DEPLOYMENT_ENV:'production'},
  {...env,OLDX_H2AH_PRIVATE_REHEARSAL:'false'}]){
  assert.equal(privateRehearsalEnabled(blocked),false);
  assert.equal((await bootstrapFourRole(role,{...opts,env:blocked,read:()=>assert.fail('must stop before reading')})).ready,false);
 }
 const urls=[];
 const transport=async url=>{
  urls.push(url);
  if(url.endsWith('/email'))return new Response(roles.gateway.principal,{headers:{'Metadata-Flavor':'Google'}});
  if(url.endsWith('/token'))return Response.json({token_type:'Bearer',access_token:'a'.repeat(40),expires_in:60},
   {headers:{'Metadata-Flavor':'Google'}});
  return new Response(null,{status:412});
 };
 const runtime=await bootstrapFourRole(role,{...opts,transport});
 assert.equal(runtime.ready,false);
 const {bucket,object,generation}=f.lifecycle.activation;
 assert.equal(urls.at(-1),`https://storage.googleapis.com/storage/v1/b/${bucket}/o/${encodeURIComponent(object)}?alt=media&generation=${generation}&ifGenerationMatch=${generation}`);
 assert.equal(urls.length,3);
});

test('cleanup requires exact version, terminal outcome and matching readbacks for all four roles',()=>{
 const f=rehearsalFixture();
 const removed=({bucket,object,generation})=>({bucket,object,generation,absent:true});
 const evidence={ledger:{authoritySha256:f.authority.digest,windowEndMs:f.expiresAtMs,state:'STOPPED',
  stopProofSha256:verifyRehearsalStop(f.authority,f.stop),stoppedAtMs:f.now()},settlementSha256:sha('readback'),
  activation:removed(f.lifecycle.activation),fixture:removed(f.configuration.media),
  product:{id:'c2_offline_product',publicViewAbsent:true,privateRecordAbsent:true},
  roles:Object.fromEntries(Object.entries(f.authority.observation.roles).map(([role,r])=>[role,{
   serviceUid:r.serviceUid,candidateRevision:r.revision,oldRevision:r.oldRevision,oldPercent:100,
   candidatePercent:0,candidateTagAbsent:true,baselineIamSha256:sha(role),finalIamSha256:sha(role)}]))};
 assert.equal(verifyRehearsalCleanup(f.authority,evidence,{now:f.now}),true);
 for(const mismatch of [{settlementSha256:null},{fixture:{...evidence.fixture,generation:'999'}},
  {ledger:{...evidence.ledger,reservation:sha('pending')}},
  {ledger:{...evidence.ledger,reservation:sha('unknown'),responseSha256:sha('ambiguous'),stoppedOutcome:'UNKNOWN'}},
  {roles:{...evidence.roles,reader:{...evidence.roles.reader,candidateTagAbsent:false}}}])
  assert.equal(verifyRehearsalCleanup(f.authority,{...evidence,...mismatch},{now:f.now}),false);
});

test('six synthetic stages preserve the singleton, request claims and status-read budget',async()=>{
 const {lifecycleHttpFixture}=await import('./step05-lifecycle-http-fixture.mjs');
 const {createStagingMarketplaceBinding}=await import('../../scripts/staging-marketplace-context.mjs');
 const {createC2H2LifecycleStageLedger,lifecycleRecordId}=await import('../../scripts/c2-h2-lifecycle-stage-ledger.mjs');
 const {createRehearsalLifecycleApprovalVerifier}=await import('../../scripts/c2-h2-lifecycle-approval.mjs');
 const f=rehearsalFixture('six-steps');
 function makeStore(){
  const store=lifecycleHttpFixture({wire:()=>assert.fail('No network')});
  const binding=createStagingMarketplaceBinding({...store.options.runtimeOptions,
   rehearsalScope:{authority:f.authority,ledgerId:lifecycleRecordId(f.policy)}});
  const verifier=createRehearsalLifecycleApprovalVerifier({authority:f.authority,policy:f.policy});
  return {store,make:()=>createC2H2LifecycleStageLedger({enabled:true,binding,policy:f.policy,verifyLifecycleApproval:verifier,now:f.now})};
 }
 const first=makeStore(),second=makeStore();
 try{
  const ledger=first.make(),peer=first.make(),authSha256=sha('auth');
  const input=i=>({...Object.fromEntries(Object.entries(f.policy.phases[i]).filter(([k])=>k!=='maxSuccessfulCommits')),
   requestSha256:sha('request '+i),sessionSha256:sha('session'),authSha256});
  assert.equal((await second.make().stop({proof:f.stop})).allowed,true);
  assert.equal((await second.make().reserve(input(0))).allowed,false);
  assert.equal((await ledger.reserve({...input(0),actor:f.actors.buyer})).allowed,false);
  assert.equal((await ledger.reserve(input(1))).allowed,false);
  for(const [i,op] of ['save','save','list','detail','save','save'].entries()){
   const rivals=await Promise.all([ledger.reserve(input(i)),peer.reserve(input(i))]);
   assert.equal(rivals.filter(result=>result.allowed).length,1);
   const {reservation}=rivals.find(result=>result.allowed);
   const claim={proofSha256:sha('proof '+i),bodyHash:input(i).requestSha256,authHash:authSha256,
    path:'/api/staging/marketplace/'+op};
   assert.equal((await peer.claimSign({reservation,...claim,bodyHash:sha('changed')})).allowed,false);
   assert.equal((await ledger.claimSign({reservation,...claim})).allowed,true);
   assert.equal((await peer.claimSign({reservation,...claim})).allowed,false);
   for(const status of ['sign-version','sign-public','verify-version','verify-public']){
    assert.equal((await ledger.consumeStatusRead({reservation,operation:status})).allowed,true);
    assert.equal((await peer.consumeStatusRead({reservation,operation:status})).allowed,false);
   }
   assert.equal((await peer.claimBackend(claim)).allowed,true);
   assert.equal((await ledger.finish({reservation,outcome:'CONFIRMED',responseSha256:sha('response '+i)})).allowed,true);
  }
  assert.equal((await ledger.reserve(input(0))).allowed,false);
  const row=first.store.f.get('marketplaceRateLimits_v1',ledger.recordId);
  assert.equal(row.state,'COMPLETE');
  assert.equal(row.signAttempts,6);
  assert.equal(row.statusReads,24);
  assert.equal(row.requests,6);
 }finally{first.store.integration.destroy();second.store.integration.destroy();}
});

test('private tagged listener allows a valid proof after an invalid first request and pins it on warm requests',async()=>{
 const {createFourRoleServer,closeFourRoleServer}=await import('../../functions/staging-marketplace/four-role/server.mjs');
 const {REHEARSAL_PROOF}=await import('../../functions/staging-marketplace/four-role/contract.mjs');
 const {once}=await import('node:events');
 const {request}=await import('node:http');
 const f=rehearsalFixture('listener'),facts=f.configuration.roles.mediator;
 let loads=0,dispatches=0;
 const runtime={ready:true,isBound:()=>f.authority.fresh(),origin:facts.origin,routeOrigin:facts.routeOrigin,
  fetch:async()=>{dispatches++;return new Response(null,{status:204});}};
 const server=createFourRoleServer({role:'mediator',rehearsal:true,async loadRuntime({rehearsalProof}){
  loads++;
  if(rehearsalProof==='missing-route')return {...runtime,routeOrigin:undefined};
  return rehearsalProof===f.proof?runtime:{ready:false};
 }});
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const post=(proof,host=new URL(facts.routeOrigin).host)=>new Promise((resolve,reject)=>{
  const req=request({agent:false,hostname:'127.0.0.1',port:server.address().port,path:'/api/staging/marketplace/save',
   method:'POST',headers:{Host:host,...proof?{[REHEARSAL_PROOF]:proof}:{}}},res=>{res.resume();resolve(res.statusCode);});
  req.on('error',reject);req.end('{}');
 });
 try{
  assert.equal(await post(f.proof,new URL(facts.origin).host),503);
  assert.equal(loads,0);
  assert.equal(await post('missing-route'),503);
  assert.equal(await post('missing-route',new URL(facts.origin).host),503);
  assert.equal(await post('bad-proof'),403);
  assert.equal(await post(f.proof),204);
  assert.equal(await post(f.proof+'x'),403);
  assert.equal(await post(null),403);
  assert.equal(dispatches,1);
  f.setTime(f.expiresAtMs);
  assert.equal(await post(f.proof),503);
  assert.equal(loads,3);
 }finally{await closeFourRoleServer(server,runtime);}
});
