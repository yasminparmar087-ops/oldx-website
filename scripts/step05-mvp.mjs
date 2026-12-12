// Offline projection only. No target discovery, policy writes, signing or release authority.
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {canonical, ROLES, sha} from '../functions/staging-marketplace/four-role/contract.mjs';
import {H2S_SPKI_SHA256} from './c2-h2-independent-kms-version-status.mjs';
import {collectFourRoleClosure} from './step05-h2ah-source-package.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = path => readFile(root + path, 'utf8');
const roles = Object.keys(ROLES);
const actors = [...roles, 'client', 'publisher'];
const base = 'sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3';
const oldUIDs = new Set([...roles.map(r => ROLES[r].uid), '117895620693652440439']);
const requireFact = (ok, code) => { if (!ok) throw Error(code); };
const exact = (obj, fields) => requireFact(obj && Object.getPrototypeOf(obj) === Object.prototype &&
  canonical(Object.keys(obj).sort()) === canonical([...fields].sort()), 'FIELDS');
const matches = (value, re) => typeof value === 'string' && re.test(value);
const digest = value => matches(value, /^(?!0{64}$)[a-f0-9]{64}$/);
const hash = obj => sha(canonical(obj));

function validate(t) {
  exact(t, ['project','number','uids','kmsSpki','run','activation','fixture']);
  requireFact(matches(t.project, /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/) &&
    !/oldx-staging|prod|^demo-/.test(t.project) &&
    matches(t.number, /^[1-9][0-9]{5,11}$/) && t.number !== '38472235077', 'PROJECT');
  exact(t.uids, actors);
  const uids = Object.values(t.uids);
  requireFact(new Set(uids).size === actors.length && uids.every(v =>
    matches(v, /^[1-9][0-9]{20}$/) && !oldUIDs.has(v)), 'UID');
  requireFact(digest(t.kmsSpki) && t.kmsSpki !== H2S_SPKI_SHA256, 'KMS_PIN');
  requireFact(matches(t.run, /^[A-Za-z0-9_-]{1,30}$/) && t.run !== 'b7522402129', 'RUN');
  requireFact(matches(t.activation, /^step05\/activation\/[a-f0-9]{32}\.json$/) &&
    matches(t.fixture, /^step05\/v2\/synthetic\/[a-f0-9]{32}\.webp$/), 'OBJECT');
  return hash(t);
}

// One target per isolated source review. Never select the project from a runtime request.
export async function prepareMvp(input) {
  const t = JSON.parse(canonical(input));
  const targetSha256 = validate(t);
  const dir = 'deployment/four-role/';
  const replacements = [
    ...roles.map(r => [ROLES[r].uid, t.uids[r]]),
    [H2S_SPKI_SHA256, t.kmsSpki],
    ['38472235077', t.number], ['oldx-staging', t.project],
  ];
  const rewrite = text => text.replace(new RegExp(replacements.map(([k]) => k).join('|'), 'g'),
    match => replacements.find(([k]) => k === match)[1]);
  const manifest = JSON.parse(rewrite(await read(dir + 'manifest.json')));
  requireFact(manifest.executionAllowed === false && manifest.project === t.project, 'MANIFEST');
  manifest.runtimeBase = base;
  manifest.kms.readerGrants = 'UNVERIFIED_TARGET';
  manifest.kms.gatewaySigner = 'UNVERIFIED_TARGET';
  manifest.kms.noNewKeyOrVersion = true; // requires separately established target custody
  manifest.approvalStages = {next:'REVIEW_ONLY'};
  const files = new Set();
  for (const r of roles) {
    const service = manifest.services[r];
    requireFact(service.uid === t.uids[r] && service.runtime.defaultOff && !service.runtime.production, 'ROLE');
    service.runtime.startupHealth = '/health';
    service.cloudRunServiceTemplate.spec.template.spec.containers[0].startupProbe.httpGet.path = '/health';
    const actual = await collectFourRoleClosure(root, r);
    const recorded = JSON.parse(await read(dir + r + '/copy-closure.json'));
    requireFact(canonical(actual) === canonical(recorded.files), 'CLOSURE_' + r);
    for (const path of actual) files.add(path);
  }
  const sources = {};
  for (const path of [...files].sort()) {
    const raw = await read(path);
    let text = rewrite(raw);
    if (path === 'functions/staging-marketplace/four-role/contract.mjs') {
      // Keep the deterministic target URL only. Never reuse the legacy service hostname.
      const start = text.indexOf(' const canonicalRoot=');
      const end = text.indexOf('function candidateFacts(', start);
      requireFact(start > 0 && end > start, 'ORIGINS');
      text = text.slice(0, start) +
        " const origin='https://'+name+'-" + t.number + ".asia-south1.run.app';\n" +
        " return [{origin,routeOrigin:'https://'+candidateTag+'---'+origin.slice(8)}];\n}\n" +
        text.slice(end);
      const marker = 'if(rehearsal&&(!exact(c,';
      requireFact(text.split(marker).length === 2, 'DECLARATION');
      text = text.replace(marker, "if(rehearsal&&(c.runId!=='" + t.run +
        "'||c.clientUid!=='" + t.uids.client + "'||c.activation?.object!=='" + t.activation +
        "'||c.media?.object!=='" + t.fixture + "'||!exact(c,");
    }
    requireFact(!text.includes('lqpaz3pd5a') && replacements.every(([k]) => !text.includes(k)), 'STALE_PIN');
    sources[path] = text;
  }
  const hashes = Object.fromEntries(Object.entries(sources).map(([path,text]) => [path,sha(text)]));
  return {targetSha256, sourceSha256:hash({targetSha256, manifest, hashes}), manifest, sources,
    executionAllowed:false};
}

// All effective rights in these protected domains, after role and condition expansion.
// A resource is an exact full path. A prefix, glob, whole bucket or alternate path
// never compares equal. Use numeric account subjects to catch email reuse.
export function requiredAccess(t) {
  validate(t);
  const edges = [];
  const add = (role, permission, resource) => edges.push([t.uids[role], permission, resource]);
  const project = 'projects/' + t.project;
  const bucket = suffix => 'projects/_/buckets/' + t.project + '-step05-' + suffix + '-' + t.number + '/objects/';
  const activation = bucket('v2') + t.activation;
  const fixture = bucket('fixtures') + t.fixture;
  for (const object of [activation, fixture]) add('publisher','storage.objects.create',object);
  add('backend','storage.objects.get',fixture);
  for (const role of roles) {
    add(role,'storage.objects.get',activation);
    for (const name of role === 'backend' ? ['config','trust','cursor'] : ['config','trust'])
      add(role,'secretmanager.versions.access',project + '/secrets/oldx-step05-v2-' + name);
  }
  for (const [from,to] of [['client','mediator'],['mediator','gateway'],['gateway','backend'],
    ['gateway','reader'],['backend','reader'],['mediator','backend'],['reader','backend']]) {
    const name = to === 'reader' ? 'oldx-c2-kms-reader-h2ah' : ROLES[to].imageName;
    add(from,'run.routes.invoke',project + '/locations/asia-south1/services/' + name);
  }
  const kms = project + '/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256';
  add('gateway','cloudkms.cryptoKeyVersions.useToSign',kms);
  for (const action of ['get','viewPublicKey']) add('reader','cloudkms.cryptoKeyVersions.' + action,kms);
  return edges;
}

const evidenceDomains = ['ancestry','iam','roleContents','aliases','credentials','selectors',
  'serviceAgents','data','custody','administration','resourceContexts','noDrift'];
const tuple = (row, size) => Array.isArray(row) && row.length === size &&
  row.every(v => matches(v, /^[!-~]{1,1024}$/));

// The caller must authenticate the external receipt and its completeness separately.
// Edges describe the ability to exercise another identity, never ordinary RPC calls.
export function compareAccess(target, snapshot, reviewedSha256) {
  const targetSha256 = validate(target);
  requireFact(digest(reviewedSha256) && hash(snapshot) === reviewedSha256, 'RECEIPT_DRIFT');
  exact(snapshot, ['targetSha256','phase','evidence','unknown','rights','controls']);
  requireFact(snapshot.targetSha256 === targetSha256 &&
    ['projected','readback'].includes(snapshot.phase), 'SCOPE');
  exact(snapshot.evidence, evidenceDomains);
  requireFact(Object.values(snapshot.evidence).every(digest) && Array.isArray(snapshot.unknown) &&
    !snapshot.unknown.length, 'INCOMPLETE');
  requireFact(Array.isArray(snapshot.rights) && snapshot.rights.length <= 1024 &&
    Array.isArray(snapshot.controls) && snapshot.controls.length <= 1024, 'BOUNDS');
  const expected = new Set(requiredAccess(target).map(canonical));
  const seen = new Set();
  const reachable = new Set(Object.values(target.uids));
  for (const row of snapshot.rights) {
    requireFact(tuple(row,3) && expected.has(canonical(row)), 'EXTRA_ACCESS');
    seen.add(canonical(row));
  }
  requireFact(seen.size === expected.size, 'MISSING_ACCESS');
  // Reverse closure through workload selection, renewal, policy and delegated authority.
  // Any control of a protected actor outside itself is a review blocker.
  for (const row of snapshot.controls) requireFact(tuple(row,2), 'CONTROL_SHAPE');
  for (;;) {
    const count = reachable.size;
    for (const [caller,subject] of snapshot.controls)
      if (reachable.has(subject)) reachable.add(caller);
    if (count === reachable.size) break;
  }
  requireFact(!snapshot.controls.some(([a,b]) => reachable.has(b) && a !== b), 'INDIRECT_CONTROL');
  return {targetSha256, reviewedSha256, phase:snapshot.phase, matched:seen.size,
    effectiveIsolation:'UNVERIFIED', hosted:'NOT_RUN', executionAllowed:false};
}

// A timeout, missing object or anonymous denial cannot prove the intended boundary.
// The evidence owner supplies independently authenticated observations and state hashes.
export function reviewHostedStorage(t, readback, reviewedSha256, observations, observationsSha256) {
  const result = compareAccess(t, readback, reviewedSha256);
  requireFact(result.phase === 'readback' && digest(observationsSha256) &&
    hash(observations) === observationsSha256, 'HOSTED_RECEIPT');
  exact(observations,['targetSha256','readbackSha256','results']);
  requireFact(observations.targetSha256 === result.targetSha256 &&
    observations.readbackSha256 === reviewedSha256, 'HOSTED_SCOPE');
  const positives = requiredAccess(t).filter(([,p])=>p.startsWith('storage.'));
  const activation = positives[0][2], fixture = positives[1][2];
  const cases = positives.map(edge=>[...edge,'OK']);
  cases.push([t.uids.gateway,'storage.objects.get',fixture,'PERMISSION_DENIED'],
    [t.uids.publisher,'storage.objects.get',activation,'PERMISSION_DENIED'],
    [t.uids.client,'storage.objects.create',fixture+'.denial-probe','PERMISSION_DENIED']);
  for (const object of [activation,fixture]) {
    cases.push([t.uids.backend,'storage.objects.list',object.split('/objects/')[0],'PERMISSION_DENIED'],
      [t.uids.backend,'storage.objects.get',object+'.sibling','PERMISSION_DENIED']);
  }
  const pending = new Set(cases.map(canonical)), receipts = new Set();
  requireFact(Array.isArray(observations.results) && observations.results.length === pending.size, 'COVERAGE');
  for (const row of observations.results) {
    exact(row,['subject','permission','resource','outcome','receipt','before','after']);
    requireFact(pending.delete(canonical([row.subject,row.permission,row.resource,row.outcome])), 'OBSERVATION');
    requireFact(digest(row.receipt) && !receipts.has(row.receipt) &&
      digest(row.before) && digest(row.after), 'READBACK');
    receipts.add(row.receipt);
    if (row.outcome === 'PERMISSION_DENIED') requireFact(row.before === row.after, 'DENIAL_SIDE_EFFECT');
  }
  return {...result, hosted:'STORAGE_RECORDS_MATCH_ONLY', observationsSha256};
}
