import assert from 'node:assert/strict';
import {test} from 'node:test';
import {generateKeyPairSync,sign} from 'node:crypto';
import {prepareMvp} from './step05-mvp.mjs';
import {signedRehearsal,declarationInput,observationInput,lifecycleInput} from './step05-mvp-signed-inputs.mjs';
test('unsigned inputs match projected runtime signed claim validators, no cloud',async()=>{
 const project='bajuto-step05-synth',number='888378486197',run='r'+'a'.repeat(24);
 const uids=Object.fromEntries(['reader','backend','gateway','mediator','client','publisher'].map((r,i)=>[r,'10000000000000000000'+(i+1)]));
 const kms=generateKeyPairSync('rsa',{modulusLength:2048}).publicKey;
 const target={project,number,run,uids,kmsSpki:(await import('node:crypto')).createHash('sha256').update(kms.export({type:'spki',format:'der'})).digest('hex'),activation:'step05/activation/'+'b'.repeat(32)+'.json',fixture:'step05/v2/synthetic/'+'c'.repeat(32)+'.webp'};
 const projected=await prepareMvp(target);
 const mod=await import('data:text/javascript;base64,'+Buffer.from(projected.sources['functions/staging-marketplace/four-role/contract.mjs']).toString('base64'));
 const pm=await import('data:text/javascript;base64,'+Buffer.from(projected.sources['scripts/c2-h2-lifecycle-signing-status-contract.mjs']).toString('base64'));
 const keys=Array.from({length:3},()=>generateKeyPairSync('rsa',{modulusLength:2048}));
 const pin=i=>mod.sha(keys[i].publicKey.export({type:'spki',format:'der'}));
 const pem=i=>keys[i].publicKey.export({type:'spki',format:'pem'});
 const env=(x,i)=>{const b=Buffer.from(mod.canonical(x));return {payload:b.toString('base64url'),signature:sign('RSA-SHA256',b,keys[i].privateKey).toString('base64url')};};
 const now=1800000000000,end=now+60000,scope=pm.C2_H2_LIFECYCLE_REVIEW_SCOPE;
 const proposal={v:1,purpose:scope.purpose,projectId:project,databaseId:'(default)',runId:run,
  gatewayEmail:scope.gatewayEmail,gatewayUid:scope.gatewayUid,keyVersion:scope.keyVersion,keyPublicSpkiSha256:scope.keyPublicSpkiSha256,
  mode:'one-server-held-kms-grant',signAttempts:1,startsAtMs:now,expiresAtMs:end,
  actors:{seller:'synthetic-c2-'+run+'-seller',buyer:'synthetic-c2-'+run+'-buyer'},
  approvalSha256:mod.sha('approval'),runNonceSha256:mod.sha('nonce'),phaseNonceSha256:Object.fromEntries(scope.phases.map(x=>[x,mod.sha(x)])),
  phases:scope.phases,limits:{maxRequests:20,maxActors:2,maxProducts:1,maxPhotos:1},grantServerOnly:true,
  legacyOneSignTombstoneImmutable:true,durableStageLedgerRequired:true};
 const policy=pm.createC2H2MultiSignLifecyclePolicy({enabled:true,proposal,mode:'bounded-per-request-multisign-v1',maxSignAttempts:6});
 const facts=Object.fromEntries(Object.entries(mod.ROLES).map(([role,r],i)=>{
  const service=role==='reader'?r.imageName+'-h2ah':r.imageName;
  return [role,{...mod.candidateOrigins(role)[0],principal:r.principal,uid:r.uid,serviceUid:'00000000-0000-0000-0000-'+String(i+1).padStart(12,'0'),
   revision:service+'-p-'+run.slice(1),image:'asia-south1-docker.pkg.dev/'+project+'/'+project+'-images/'+r.imageName+'@sha256:'+mod.sha(role),
   attachments:Object.fromEntries((role==='backend'?['config','trust','cursor']:['config','trust']).map(k=>[k,'projects/'+project+'/secrets/oldx-step05-v2-'+k+'/versions/1']))}];
 }));
 const input={target,sourceRevision:'9'.repeat(40),facts,policy,releaseDigest:mod.sha('mock release'),
  signerPins:{controller:pin(0),observation:pin(1),lifecycle:pin(2)},fixtureGeneration:'33',managedPhotoId:'d'.repeat(20),declarationStartsAtMs:now-120000,startsAtMs:now,expiresAtMs:end};
 const configuration=declarationInput(input);
 assert.throws(()=>declarationInput({...input,signerPins:{...input.signerPins,lifecycle:pin(0)}}),/SIGNER_SEPARATION/);
 const d=mod.createRehearsalDeclaration({enabled:true,configuration,envelope:env(configuration,0),controllerPublicKeyPem:pem(0),controllerSpkiSha256:pin(0),now:()=>now});
 assert.ok(d);
 const readbacks=Object.fromEntries(Object.entries(facts).map(([role,f])=>[role,{serviceUid:f.serviceUid,revision:f.revision,
  readbackSha256:mod.sha('mock-'+role),ingress:'internal',invokerIamDisabled:false,oldPercent:100,candidatePercent:0,oldRevision:f.revision.replace(/-p-[a-f0-9]+$/,'-off')}]));
 const observation=observationInput(configuration,readbacks,now-30000,now);
 assert.throws(()=>observationInput(configuration,readbacks,now-300001,now),/OBSERVATION_WINDOW/);
 assert.throws(()=>observationInput(configuration,{...readbacks,reader:{...readbacks.reader,candidatePercent:1}},now-30000,now),/OBSERVATION_DRIFT/);
 const activation={claim:observation,envelope:env(observation,1),publicKeyPem:pem(1)},bytes=Buffer.from(JSON.stringify(activation));
 const lifecycle=lifecycleInput(configuration,observation,{bucket:configuration.activation.bucket,object:configuration.activation.object,generation:'44',sha256:mod.sha(bytes)});
 const proof=Buffer.from(JSON.stringify(env(lifecycle,2))).toString('base64url');
 const admission=mod.verifyRehearsalAdmission(d,proof,pem(2),()=>now);
 assert.ok(admission);
 assert.ok(mod.activateRehearsalDeclaration(d,{activation,bytes,admission,now:()=>now}));
 assert.equal(mod.activateRehearsalDeclaration(d,{activation,bytes,admission,now:()=>end}),null);

 const full={...input,proposal,publicKeys:{controller:pem(0),observation:pem(1),lifecycle:pem(2),
   kms:kms.export({type:'spki',format:'pem'})},evidence:Object.fromEntries(
    ['identity','iam','media','cleanup','security','rollback'].map(k=>[k,mod.sha(k)]))};
 const order=[];
 let runtime,observed;
 const ports={policyFor:p=>pm.createC2H2MultiSignLifecyclePolicy({enabled:true,proposal:p,
  mode:'bounded-per-request-multisign-v1',maxSignAttempts:6}),
  sign:(role,bytes)=>{order.push(role);return sign('RSA-SHA256',bytes,keys[['controller','observation','lifecycle'].indexOf(role)].privateKey);},
  attachAndObserve:(raw,trust)=>{assert.equal(trust,pin(0));runtime=JSON.parse(raw);return readbacks;},
  publishAndObserve:pub=>{
   observed=Buffer.from(pub.base64,'base64');
   return {bucket:configuration.activation.bucket,object:target.activation,generation:'44',sha256:mod.sha(observed)};
  }};
 await assert.rejects(signedRehearsal({...full,publicKeys:{...full.publicKeys,controller:pem(1)}},ports,()=>now),/CUSTODY_PIN/);
 assert.deepEqual(order,[]);
 const signed=await signedRehearsal(full,ports,()=>now-1000);
 assert.deepEqual(order,['controller','observation','lifecycle','lifecycle']);
 const declaration=mod.createRehearsalDeclaration({...runtime,enabled:true,controllerSpkiSha256:pin(0),now:()=>now});
 const admitted=mod.verifyRehearsalAdmission(declaration,signed.proof,pem(2),()=>now);
 const authority=mod.activateRehearsalDeclaration(declaration,{activation:signed.activation,bytes:observed,admission:admitted,now:()=>now});
 assert.ok(mod.verifyRehearsalStop(authority,signed.stop));
 assert.equal(mod.sha(JSON.stringify(runtime.releaseContract)),signed.lifecycle.releaseDigest);
 await assert.rejects(signedRehearsal(full,{...ports,publishAndObserve:x=>({...ports.publishAndObserve(x),sha256:mod.sha('other')})},()=>now),/PUBLICATION_DRIFT/);
});
