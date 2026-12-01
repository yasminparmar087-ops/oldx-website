import assert from 'node:assert/strict';
import test from 'node:test';
import {BUILDER_INDEX_DIGEST, BUILDER_LOCAL_ID, BUILDER_INSPECT_ARGS,
 verifyBuilderContainer, verifyBuilderVariant} from './step05-builder-container-identity.mjs';
import {parseCleanupArgs, removeRetainedBuilder, verifySavedBuilder, verifyStoppedBuilder} from './step05-stage-a2i-cleanup.mjs';
import {parseA2IApproval} from './step05-stage-a2i-once.mjs';
import {A2I_MARKER, A2I_SCOPE} from './step05-stage-a2i-control.mjs';
import {A2H_MARKER, A2H_SCOPE} from './step05-stage-a2h-control.mjs';
import {A2CSession} from './step05-stage-a2c-session.mjs';
import {NODE_ARGS} from './step05-stage-a2f-control.mjs';

const ref = BUILDER_INSPECT_ARGS.at(-1);
const id = 'a'.repeat(64), digest = 'b'.repeat(64);
const revision = '985a9168513749854f5a1db96d2df8953ba0a449';
const attempt = '3e1906e8431065975e081182';
const expected = {id, image: BUILDER_LOCAL_ID, attempt, role: 'base-builder', dockerLookupRef: ref};

function processResult(stdout = '', code = 0, stderr = '') {
 return {stdout, code, stderr, timedOut: false, overflow: false};
}
function imageInspect(fields = {}) {
 return processResult(JSON.stringify([{Id: BUILDER_LOCAL_ID, RepoDigests: [ref], Os: 'linux',
  Architecture: 'amd64', Config: {}, ...fields}]));
}
function state() {
 return {
  Id: id, Name: '/oldx-a2h-base-builder-' + attempt, Image: BUILDER_INDEX_DIGEST, Platform: 'linux',
  Config: {Image: ref, User: '65532:65532', Env: ['OLDX_H2AH_ENABLED=false'], Entrypoint: ['/usr/local/bin/node'],
   Cmd: NODE_ARGS, Labels: {'oldx.repair.attempt': attempt, 'oldx.repair.role': 'base-builder',
    'oldx.a2c.scope': A2H_SCOPE, 'oldx.a2c.source': revision}},
  HostConfig: {NetworkMode: 'none', ReadonlyRootfs: true, PortBindings: {}, PidsLimit: 128,
   Memory: 805306368, MemorySwap: 805306368, NanoCpus: 1000000000, CapDrop: ['ALL'],
   SecurityOpt: ['no-new-privileges'], RestartPolicy: {Name: 'no'},
   LogConfig: {Type: 'local', Config: {'max-size': '1m', 'max-file': '1', compress: 'false'}}},
  State: {Status: 'created', Running: false, Paused: false, Restarting: false, Dead: false, OOMKilled: false, ExitCode: 0},
  Mounts: []
 };
}

function saved() {
 const marker = {scope: A2H_SCOPE, attempt, approvedCodeRevision: revision, sourceRevision: revision};
 const runtime = {kind: 'node', status: 'FAILED', cleanup: 'UNKNOWN',
  primaryFailure: 'A2C_OWNERSHIP_OR_IMAGE_UNKNOWN', cleanupFailure: 'A2C_OWNERSHIP_OR_IMAGE_UNKNOWN'};
 const summary = {...marker, status: 'STOP_NO_RETRY', phase: 'PINNED_CACHED_BASES',
  failure: runtime.primaryFailure, production: 'OFF', security: 'HOLD',
  roles: Object.fromEntries(['mediator', 'gateway', 'backend', 'reader'].map(role => [role, {status: 'NOT_ATTEMPTED'}])),
  preflight: {markerFreeAdmission: {passed: true}, a2gEvidenceSha256: digest,
   baseProbes: {builder: runtime, runtime: {kind: 'node', status: 'PASS', cleanup: 'REMOVED', shutdown: {exit: 0, oom: false}}},
   baseAcquisition: {builder: {id: BUILDER_LOCAL_ID, expectedImageId: BUILDER_LOCAL_ID,
    platform: 'linux/amd64', repositoryDigest: ref, dockerLookupRef: ref}}}};
 const inspect = {stage: 'base-builder-INSPECT', ...processResult(JSON.stringify([state()]))};
 return {marker, resourceMarker: {scope: A2H_SCOPE, attempt}, summary, runtime: {...runtime}, result: {...runtime},
  commands: [{stage: 'builder-BASE-IDENTITY', ...imageInspect()},
   {stage: 'base-builder-CREATE', ...processResult(id + '\n')}, inspect, {...inspect}]};
}

test('exact index and exact local representations each require independent platform proof', () => {
 const proof = verifyBuilderVariant(imageInspect(), BUILDER_LOCAL_ID);
 assert.equal(verifyBuilderContainer(state(), expected, proof).Image, BUILDER_INDEX_DIGEST);
 assert.equal(verifyBuilderContainer({...state(), Image: BUILDER_LOCAL_ID}, expected, proof).Image, BUILDER_LOCAL_ID);
 assert.throws(() => verifyBuilderContainer(state(), expected, {...proof}), {code: 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED'});
});

for (const [name, fields] of [
 ['wrong inspected local ID', {Id: 'sha256:' + digest}],
 ['wrong inspected platform', {Architecture: 'arm64'}],
 ['unapproved extra repository digest', {RepoDigests: [ref, 'example/node@' + BUILDER_INDEX_DIGEST]}],
 ['unpinned repository alias', {RepoDigests: ['node@sha256:' + digest]}]
]) {
 test('rejects ' + name, () => assert.throws(() => verifyBuilderVariant(imageInspect(fields), BUILDER_LOCAL_ID)));
}

for (const [name, patch, code] of [
 ['wrong container image', s => {s.Image = 'sha256:' + digest;}, 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED'],
 ['missing Config.Image', s => {delete s.Config.Image;}, 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED'],
 ['noncanonical Config.Image', s => {s.Config.Image = 'node@' + BUILDER_INDEX_DIGEST;}, 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED'],
 ['wrong owner label', s => {s.Config.Labels['oldx.repair.attempt'] = 'd'.repeat(24);}, 'OWNERSHIP_OR_IMAGE_UNKNOWN'],
 ['wrong source label', s => {s.Config.Labels['oldx.a2c.source'] = 'e'.repeat(40);}, 'A2C_CONTAINER_POLICY_DRIFT'],
 ['published port', s => {s.HostConfig.PortBindings = {'80/tcp': [{HostPort: '80'}]};}, 'ISOLATION_UNKNOWN'],
 ['contradictory manifest platform', s => {s.ImageManifestDescriptor = {digest: BUILDER_INDEX_DIGEST, platform: {os: 'linux', architecture: 'arm64'}};}, 'A2I_BUILDER_CONTAINER_VARIANT_CONTRADICTION'],
 ['running container', s => {s.State.Running = true;}, 'A2I_RETAINED_BUILDER_NOT_SAFE_STOPPED'],
 ['paused container', s => {s.State.Paused = true;}, 'A2I_RETAINED_BUILDER_NOT_SAFE_STOPPED'],
 ['OOM state', s => {s.State.OOMKilled = true;}, 'A2I_RETAINED_BUILDER_NOT_SAFE_STOPPED']
]) {
 test('retained cleanup rejects ' + name, () => {
  const container = state();
  patch(container);
  const proof = verifyBuilderVariant(imageInspect(), BUILDER_LOCAL_ID);
  assert.throws(() => verifyStoppedBuilder(container, id, proof), {code});
 });
}

test('retained records identify exactly the original Builder without changing its STOP outcome', () => {
 const evidence = saved();
 assert.equal(verifySavedBuilder(evidence).id, id);
 assert.equal(evidence.runtime.cleanup, 'UNKNOWN');
 evidence.commands[1].stdout = 'd'.repeat(64);
 assert.throws(() => verifySavedBuilder(evidence), {code: 'OWNERSHIP_OR_IMAGE_UNKNOWN'});
});

async function cleanupFixture({modifyBefore, removed = processResult(id + '\n'),
 absent = processResult('[]\n', 1, 'error: no such object: ' + id + '\n'), recheck} = {}) {
 const target = {...verifySavedBuilder(saved()), digest};
 const events = [];
 const before = state();
 modifyBefore?.(before);
 const run = removeRetainedBuilder({target, approved: revision,
  save: async name => {events.push(name);},
  claim: async () => {events.push('claim');},
  recheck: async () => {events.push('recheck'); await recheck?.();},
  call: async args => {
   events.push([...args]);
   if (args[0] === 'image') return imageInspect();
   if (args[1] === 'rm') return removed;
   return events.includes('remove') ? absent : processResult(JSON.stringify([before]));
  }});
 return {events, run};
}

test('cleanup claims first and removes exactly one full ID without force', async () => {
 const {events, run} = await cleanupFixture();
 await run;
 assert.deepEqual(events, [[...BUILDER_INSPECT_ARGS], ['container', 'inspect', id], 'builder-variant',
  'immediate-before', 'recheck', 'claim', ['container', 'rm', id], 'remove',
  ['container', 'inspect', id], 'after-remove', 'recheck', 'summary']);
});

for (const [name, options, code, claimed] of [
 ['live state drift', {modifyBefore: s => {s.State.Status = 'exited';}}, 'A2I_RETAINED_BUILDER_STATE_DRIFT', false],
 ['source or retained evidence drift', {recheck: async () => {throw Object.assign(Error(), {code: 'DRIFT'});}}, 'DRIFT', false],
 ['short remove acknowledgment', {removed: processResult(id.slice(0, 12))}, 'A2I_REMOVAL_ACK_UNVERIFIED', true],
 ['wrong absence target', {absent: processResult('[]', 1, 'error: no such object: ' + digest)}, 'A2I_REMOVAL_ABSENCE_UNVERIFIED', true]
]) {
 test('cleanup stops on ' + name, async () => {
  const {events, run} = await cleanupFixture(options);
  await assert.rejects(run, {code});
  assert.equal(events.includes('claim'), claimed);
  assert.equal(events.filter(x => Array.isArray(x) && x[1] === 'rm').length, Number(claimed));
  assert.equal(events.includes('summary'), false);
 });
}

test('cleanup and A2I default OFF and reject each other’s approvals', () => {
 const cleanup = ['--remove-exact-a2h-builder-once', '--approved-source-sha', revision,
  '--approve-one-nonforce-removal', '--approved-a2h-evidence-sha256', digest];
 const execute = ['--execute-a2i-once', '--approve-two-base-probes-and-four-source-checks',
  '--approve-locked-npm-and-mediator-first-builds', '--approved-source-sha', revision,
  '--approved-a2h-builder-cleanup-sha256', digest];
 assert.equal(parseCleanupArgs(cleanup).review, false);
 assert.equal(parseCleanupArgs(['--review-retained-builder', '--approved-source-sha', revision]).review, true);
 assert.deepEqual(parseA2IApproval(execute), {approved: revision, evidenceSha256: digest});
 for (const bad of [[], execute, cleanup.slice(0, -1)]) assert.throws(() => parseCleanupArgs(bad));
 for (const bad of [[], cleanup, execute.slice(0, -1)]) assert.throws(() => parseA2IApproval(bad));
 assert.notEqual(A2I_MARKER, A2H_MARKER);
 assert.equal(new A2CSession({profile: 'A2I'}).scope, A2I_SCOPE);
});

test('only the A2I Builder session accepts the proven index form', async () => {
 const proof = verifyBuilderVariant(imageInspect(), BUILDER_LOCAL_ID);
 const name = 'oldx-a2i-base-builder-' + attempt;
 const container = state();
 container.Name = '/' + name;
 container.Config.Labels['oldx.a2c.scope'] = A2I_SCOPE;
 const session = new A2CSession({profile: 'A2I', attempt, revision,
  command: async args => {
   assert.deepEqual(args, ['inspect', name]);
   return processResult(JSON.stringify([container]));
  },
  save: async () => {}
 });
 const target = {...expected, nodePath: '/usr/local/bin/node', args: NODE_ARGS};
 await assert.rejects(session.inspect(name, 'base-builder', target),
  {code: 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED'});
 assert.equal((await session.inspect(name, 'base-builder', {...target, builderProof: proof})).Id, id);
 const historical = new A2CSession({profile: 'A2H', attempt, revision,
  command: async () => processResult(JSON.stringify([state()])), save: async () => {}});
 await assert.rejects(historical.inspect('oldx-a2h-base-builder-' + attempt, 'base-builder',
  {...target, builderProof: proof}), {code: 'OWNERSHIP_OR_IMAGE_UNKNOWN'});
});
