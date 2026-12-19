import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,rm,readFile,appendFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {prepareRelease,publicPin} from '../../scripts/step05-mvp-release.mjs';
import {c2Crc32c} from '../../scripts/c2-kms-request-signing.mjs';
import {digest} from '../../scripts/step05-four-role-packaging.mjs';

test('synthetic release binds only target source, checks worker inventory and stays OFF',async t=>{
  const out=await mkdtemp(tmpdir()+'/synth-');
  t.after(()=>rm(out,{recursive:true,force:true}));
  const project='bajuto-step05-synth';
  const pem=generateKeyPairSync('rsa',{modulusLength:2048}).publicKey.export({type:'spki',format:'pem'});
  const publicKey={pem,pemCrc32c:c2Crc32c(Buffer.from(pem)),protectionLevel:'SOFTWARE',
    algorithm:'RSA_SIGN_PKCS1_2048_SHA256',name:'projects/'+project+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256/cryptoKeyVersions/1'};
  assert.throws(()=>publicPin({...publicKey,name:publicKey.name+'0'}));
  assert.throws(()=>publicPin({...publicKey,pemCrc32c:'-1'}));
  const roles=['mediator','gateway','backend','reader'];
  const uids=Object.fromEntries([...roles,'client','publisher'].map((r,i)=>[r,'1'.repeat(20)+i]));
  const target={project,number:'888378486197',uids,run:'r'+'a'.repeat(24),
    activation:'step05/activation/'+'1'.repeat(32)+'.json',fixture:'step05/v2/synthetic/'+'2'.repeat(32)+'.webp'};
  const r=await prepareRelease({target,publicKey},out,'b'.repeat(40));
  assert.equal(r.executionAllowed,false);
  assert.equal(r.archiveSha256,digest(await readFile(out+'/source.tgz')));
  execFileSync('tar',['xzf',out+'/source.tgz','-C',out]);
  assert.equal(new Set(r.build.images).size,4);
  for(const [i,role] of roles.entries()){
    const cwd=out+'/'+role,step=r.build.steps[i];
    const s=r.services[role],spec=s.spec.template.spec;
    assert.equal(s.metadata.annotations['run.googleapis.com/ingress'],'internal');
    assert.equal(spec.volumes,undefined);
    assert.equal(spec.containerConcurrency,1);
    assert.equal(spec.containers[0].env[0].value,'false');
    assert(step.script.includes(r.build.images[i]));
    execFileSync('bash',['-n'],{input:step.script});
    const check=step.script.split("image='")[0].replace('/workspace/'+role,cwd);
    const verify=()=>execFileSync('bash',[],{input:check,stdio:'pipe'});
    verify();
    const contract=cwd+'/functions/staging-marketplace/four-role/contract.mjs';
    assert((await readFile(contract,'utf8')).includes(r.pinned.uids[role]));
    await appendFile(contract,' ');
    assert.throws(verify);
  }
});

test('route repair packages only Mediator and Gateway and binds their true revision',async t=>{
 const {prepareRouteRepair}=await import('../../scripts/step05-mvp-release.mjs');
 const {releaseInput}=await import('../../scripts/step05-mvp-signed-inputs.mjs');
 const {canonical,sha}=await import('../../functions/staging-marketplace/four-role/contract.mjs');
 const out=await mkdtemp(tmpdir()+'/route-repair-');
 t.after(()=>rm(out,{recursive:true,force:true}));
 const project='bajuto-step05-synth',number='888378486197',run='r'+'f'.repeat(24);
 const roles=['mediator','gateway','backend','reader'];
 const uids=Object.fromEntries([...roles,'client','publisher'].map((r,i)=>[r,'1'.repeat(20)+i]));
 const pinned={project,number,run,uids,kmsSpki:sha('kms'),activation:'step05/activation/'+'1'.repeat(32)+'.json',
   fixture:'step05/v2/synthetic/'+'2'.repeat(32)+'.webp'};
 const base='asia-south1-docker.pkg.dev/'+project+'/'+project+'-images/oldx-step05-v2-custom-base@sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3';
 const sourceRevision='b'.repeat(40),repairRevision='c'.repeat(40);
 const prior={executionAllowed:false,pinned,base,revision:sourceRevision,targetSha256:sha(canonical(pinned))};
 await assert.rejects(prepareRouteRepair(prior,out,sourceRevision));
 const r=await prepareRouteRepair(prior,out,repairRevision);
 assert.deepEqual(Object.keys(r.services),['mediator','gateway']);
 assert.deepEqual(r.build.steps.map(s=>s.id),['v2-build-mediator','v2-build-gateway']);
 assert.equal(r.build.images.length,2);
 assert.equal(r.executionAllowed,false);
 const paths=execFileSync('tar',['tzf',out+'/source.tgz'],{encoding:'utf8'}).trim().split('\n');
 assert.ok(paths.length&&paths.every(f=>/^(mediator|gateway)\//.test(f)));
 const facts=Object.fromEntries(roles.map(role=>[role,{principal:role,image:sha(role)}]));
 const evidence=Object.fromEntries(['identity','iam','media','cleanup','security','rollback'].map(k=>[k,sha(k)]));
 const {contract,releaseDigest}=releaseInput({target:pinned,facts,sourceRevision,repairRevision,
   managedPhotoId:'d'.repeat(20),startsAtMs:100,expiresAtMs:200},evidence);
 const declaration={configuration:{sourceRevision,releaseDigest,roles:facts}};
 const config={identityEvidence:evidence.identity,releaseContract:contract};
 for(const role of ['mediator','gateway']){
  const cwd=out+'/contexts/'+role;
  const prov=JSON.parse(await readFile(cwd+'/deployment/four-role/source-provenance.json'));
  assert.equal(prov.sourceRevision,repairRevision);
  assert.equal(prov.routeBaseRevision,sourceRevision);
  const moduleRoot=cwd+'/functions/staging-marketplace/four-role/';
  const {sourceMatches}=await import(moduleRoot+'contract.mjs');
  assert.ok((await readFile(moduleRoot+'bindings.mjs','utf8')).includes('routeOrigin:facts.'+role+'.routeOrigin'));
  assert.ok(sourceMatches(prov,role,declaration,config,true));
  assert.equal(sourceMatches(prov,role,declaration,config,false),false);
  assert.equal(sourceMatches({...prov,sourceRevision:'d'.repeat(40)},role,declaration,config,true),false);
  assert.equal(sourceMatches(prov,role,declaration,{...config,identityEvidence:sha('other')},true),false);
  assert.equal(sourceMatches({...prov,role:'backend'},'backend',declaration,config,true),false);
  assert.equal(sourceMatches({role:'backend',sourceRevision},'backend',declaration,config,true),true);
 }
});
