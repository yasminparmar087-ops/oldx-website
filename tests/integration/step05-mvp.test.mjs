import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, writeFile, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {prepareMvp, requiredAccess, compareAccess, reviewHostedStorage} from '../../scripts/step05-mvp.mjs';
import {ROLES, sha, canonical} from '../../functions/staging-marketplace/four-role/contract.mjs';
import {H2S_SPKI_SHA256} from '../../scripts/c2-h2-independent-kms-version-status.mjs';

const target = {
  project:'synthetic-example', number:'123456789012', kmsSpki:sha('new synthetic kms'),
  uids:Object.fromEntries([...Object.keys(ROLES),'client','publisher'].map((r,i) => [r,String(i+1).repeat(21)])),
  run:'fresh-only', activation:'step05/activation/'+'a'.repeat(32)+'.json',
  fixture:'step05/v2/synthetic/'+'b'.repeat(32)+'.webp',
};
const hash = x => sha(canonical(x));
const sample = () => ({
  targetSha256:hash(target), phase:'projected', unknown:[], rights:requiredAccess(target), controls:[],
  evidence:Object.fromEntries(['ancestry','iam','roleContents','aliases','credentials','selectors',
    'serviceAgents','data','custody','administration','resourceContexts','noDrift'].map(k=>[k,sha(k)])),
});
const check = x => compareAccess(target,x,hash(x));

test('isolated copy closure imports the new target and rejects the old project before I/O', async t => {
  const bundle = await prepareMvp(target);
  assert.equal(bundle.executionAllowed,false);
  const dir = await mkdtemp(join(tmpdir(),'mvp-source-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  for (const [path,source] of Object.entries(bundle.sources)) {
    const file = join(dir,path);
    assert.doesNotMatch(source,/oldx-staging|38472235077|lqpaz3pd5a/);
    await mkdir(dirname(file),{recursive:true});
    await writeFile(file,source,{flag:'wx'});
  }
  const load = name => import(pathToFileURL(join(dir,name+'.mjs')).href);
  const prefix = 'functions/staging-marketplace/four-role/';
  const bound = await load(prefix+'contract');
  const boot = await load(prefix+'bootstrap');
  const signing = await load('scripts/c2-h2-private-gateway-signing-composition');
  const scope = (await load('scripts/c2-h2-lifecycle-signing-status-contract')).C2_H2_LIFECYCLE_REVIEW_SCOPE;
  assert.equal(signing.C2_H2_GATEWAY_UID,target.uids.gateway);
  assert.equal(scope.keyPublicSpkiSha256,target.kmsSpki);
  assert.equal(scope.projectId,target.project);
  const env = {OLDX_H2AH_PRIVATE_REHEARSAL:'true',OLDX_H2AH_ENABLED:'true',
    OLDX_FIREBASE_ENV:'staging',OLDX_FIREBASE_PROJECT_ID:target.project};
  assert.equal(boot.privateRehearsalEnabled(env),true);
  for (const role of Object.keys(ROLES)) {
    const svc = bundle.manifest.services[role];
    assert.equal(bound.ROLES[role].uid,target.uids[role]);
    assert.equal(bound.ROLES[role].principal,svc.serviceAccount);
    assert.equal(svc.runtime.startupHealth,'/health');
    assert.equal(svc.runtime.defaultOff,true);
    assert.deepEqual(bound.candidateOrigins(role).map(r=>r.origin),
      ['https://'+svc.serviceName+'-'+target.number+'.asia-south1.run.app']);
    const calls = [];
    const off = await boot.bootstrapFourRole(role,{env:{...env,GOOGLE_CLOUD_PROJECT:'oldx-staging'},
      read:()=>calls.push('mount'),transport:()=>calls.push('network')});
    assert.equal(off.ready,false);
    assert.deepEqual(calls,[]);
  }
});

test('legacy targets, reused pins, injection and duplicate accounts are rejected', () => {
  for (const patch of [{project:'oldx-staging'},{project:'customer-prod'},{project:'x.*\\n'},
    {number:'38472235077'},{run:'b7522402129'},{kmsSpki:H2S_SPKI_SHA256},
    {uids:{...target.uids,reader:ROLES.gateway.uid}},{uids:{...target.uids,client:target.uids.backend}},
    {activation:'step05/activation/*'},{fixture:'../other.webp'},{allowProduction:true}])
    assert.throws(()=>requiredAccess({...target,...patch}));
});

test('exact protected workload set and seven Storage operations, no execution authority', () => {
  const s = sample();
  const storage = s.rights.filter(([,p])=>p.startsWith('storage.'));
  const alias = uid => Object.keys(target.uids).find(k=>target.uids[k]===uid);
  assert.deepEqual(storage.map(([u,p,r])=>[alias(u),p.split('.')[2],r.split('/objects/')[1]]),
    [['publisher','create',target.activation],['publisher','create',target.fixture],
     ['backend','get',target.fixture], ...['mediator','gateway','backend','reader'].map(r=>[r,'get',target.activation])]);
  for (const phase of ['projected','readback']) {
    const result = check({...s,phase});
    assert.equal(result.matched,26);
    assert.equal(result.executionAllowed,false);
    assert.equal(result.effectiveIsolation,'UNVERIFIED');
  }
});

test('reject any added principal, scope, privilege, delegation or missing positive', () => {
  const s = sample();
  const [uid,permission,resource] = s.rights[0];
  for (const extra of [['unknown',permission,resource],[uid,permission,resource+'.other'],
    [uid,permission,'*'],[uid,'storage.objects.list',resource.split('/objects/')[0]],
    [target.uids.gateway,'secretmanager.versions.access','projects/synthetic-example/secrets/oldx-step05-v2-cursor'],
    [target.uids.reader,'cloudkms.cryptoKeyVersions.useToSign',s.rights.at(-1)[2]]])
    assert.throws(()=>check({...s,rights:[...s.rights,extra]}),/EXTRA_ACCESS/);
  assert.throws(()=>check({...s,rights:s.rights.slice(1)}),/MISSING_ACCESS/);
  assert.throws(()=>check({...s,controls:[['editor','worker'],['worker',uid]]}),/INDIRECT_CONTROL/);
});

test('reject receipt drift, unreviewed paths and cross-run evidence', () => {
  const s = sample();
  assert.throws(()=>compareAccess(target,{...s,phase:'readback'},hash(s)),/RECEIPT_DRIFT/);
  assert.throws(()=>check({...s,targetSha256:sha('other run')}),/SCOPE/);
  assert.throws(()=>check({...s,unknown:['service agent']}),/INCOMPLETE/);
  delete s.evidence.selectors;
  assert.throws(()=>check(s),/FIELDS/);
});

test('hosted storage evidence rejects wrong issuer, missing denial, 404, duplicates and side effects', () => {
  const readback = {...sample(), phase:'readback'};
  const rows = readback.rights.filter(([,p])=>p.startsWith('storage.'));
  const activation = rows[0][2], fixture = rows[1][2];
  const cases = rows.map(row=>[...row,'OK']);
  const deny = (who,op,r)=>cases.push([target.uids[who],'storage.objects.'+op,r,'PERMISSION_DENIED']);
  deny('gateway','get',fixture);
  deny('publisher','get',activation);
  deny('client','create',fixture+'.denial-probe');
  for (const object of [activation,fixture]) {
    deny('backend','list',object.split('/objects/')[0]);
    deny('backend','get',object+'.sibling');
  }
  const results = cases.map(([subject,permission,resource,outcome],i)=>({
    subject,permission,resource,outcome,receipt:sha('synthetic'+i),before:sha('state'),after:sha('state')}));
  const review = rows=>{
    const evidence={targetSha256:hash(target),readbackSha256:hash(readback),results:rows};
    return reviewHostedStorage(target,readback,hash(readback),evidence,hash(evidence));
  };
  assert.equal(review(results).executionAllowed,false);
  assert.throws(()=>review(results.slice(0,-1)),/COVERAGE/);
  for (const patch of [{subject:target.uids.client},{outcome:'NOT_FOUND'},
    {receipt:results[0].receipt},{after:sha('changed')}])
    assert.throws(()=>review([...results.slice(0,-1),{...results.at(-1),...patch}]));
});
