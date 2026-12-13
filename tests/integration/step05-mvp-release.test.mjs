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
