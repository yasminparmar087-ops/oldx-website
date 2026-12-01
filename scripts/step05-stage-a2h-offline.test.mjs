import assert from 'node:assert/strict';
import test from 'node:test';
import {A2H_MARKER, A2H_SCOPE, verifySavedA2G} from './step05-stage-a2h-control.mjs';
import {parseA2HApproval} from './step05-stage-a2h-once.mjs';
import {A2G_MARKER, A2G_SCOPE} from './step05-stage-a2g-control.mjs';
import {NODE_ARGS} from './step05-stage-a2f-control.mjs';
import {A2CSession} from './step05-stage-a2c-session.mjs';
import {A2D_BASES} from './step05-stage-a2d-bases.mjs';

const id = '1'.repeat(64), image = 'sha256:' + '2'.repeat(64), attempt = '3'.repeat(24);
const revision = '34cba4eefded3b19c0779f12a4cd66912086ee95';
const ref = A2D_BASES.runtime.ref;
const prefix = 'base-runtime-';

function fixture() {
 const node = {major: 24, minor: 22, patch: 3};
 const marker = {scope: A2G_SCOPE, attempt, approvedCodeRevision: revision, sourceRevision: revision};
 const runtime = {kind: 'node', status: 'FAILED', cleanup: 'UNKNOWN',
  primaryFailure: 'A2C_CLEANUP_UNKNOWN', cleanupFailure: 'A2C_REMOVAL_ABSENCE_UNVERIFIED',
  containerId: id, imageId: image, dockerLookupRef: ref, result: node,
  shutdown: {exit: 0, oom: false}, main: {running: false, exit: 0, oom: false}};
 const summary = {...marker, status: 'STOP_NO_RETRY', phase: 'PINNED_CACHED_BASES',
  failure: 'A2C_CLEANUP_UNKNOWN', production: 'OFF', security: 'HOLD',
  roles: Object.fromEntries(['mediator', 'gateway', 'backend', 'reader'].map(role =>
   [role, {status: 'NOT_ATTEMPTED'}])),
  preflight: {markerFreeAdmission: {passed: true}, baseProbes: {runtime},
   baseAcquisition: {runtime: {id: image, expectedImageId: image, dockerLookupRef: ref,
    repositoryDigest: ref, platform: 'linux/amd64'}}}};
 const stopped = {Status: 'exited', Running: false, Paused: false, Restarting: false, Dead: false,
  OOMKilled: false, ExitCode: 0};
 const state = {Id: id, Image: image, Name: '/oldx-a2g-base-runtime-' + attempt, State: stopped,
  Config: {User: '65532:65532', Env: ['OLDX_H2AH_ENABLED=false'], Entrypoint: ['/nodejs/bin/node'],
   Cmd: NODE_ARGS, Labels: {'oldx.repair.attempt': attempt, 'oldx.repair.role': 'base-runtime',
    'oldx.a2c.scope': A2G_SCOPE, 'oldx.a2c.source': revision}},
  HostConfig: {NetworkMode: 'none', ReadonlyRootfs: true, PortBindings: {}, PidsLimit: 128,
   Memory: 805306368, MemorySwap: 805306368, NanoCpus: 1000000000, CapDrop: ['ALL'],
   SecurityOpt: ['no-new-privileges'], RestartPolicy: {Name: 'no'},
   LogConfig: {Type: 'local', Config: {'max-size': '1m', 'max-file': '1', compress: 'false'}}},
  Mounts: []};
 const command = (stage, stdout, code = 0, stderr = '') =>
  ({stage, stdout, stderr, code, timedOut: false, overflow: false});
 const inspect = () => command(prefix + 'INSPECT', JSON.stringify([state]));
 return {marker, resourceMarker: {scope: A2G_SCOPE, attempt}, summary,
  runtime: structuredClone(runtime), result: structuredClone(runtime),
  commands: [
   command('runtime-BASE-IDENTITY', JSON.stringify([{Id: image, Os: 'linux', Architecture: 'amd64',
    RepoDigests: [ref], Config: {}}])),
   command(prefix + 'CREATE', id + '\n'), inspect(), command(prefix + 'START', id + '\n'),
   command(prefix + 'WAIT', '0\n'), command(prefix + 'LOGS', JSON.stringify({
    schema: 'oldx.a2c.node.v1', node: '24.22.3', uid: 65532, gid: 65532})),
   inspect(), inspect(), inspect(), command(prefix + 'REMOVE', id + '\n'),
   command(prefix + 'ABSENT-INSPECT', '[]\n', 1, 'error: no such object: ' + id + '\n')
  ]};
}

test('A2H binds the exact saved receipt chain and keeps A2G marked failed', () => {
 const evidence = fixture();
 assert.deepEqual(verifySavedA2G(evidence), {id, image});
 assert.equal(evidence.runtime.cleanup, 'UNKNOWN');
 assert.equal(evidence.summary.status, 'STOP_NO_RETRY');
});

for (const [name, mutate, code] of [
 ['other source', e => {e.marker.sourceRevision = '4'.repeat(40);}, 'A2H_A2G_MARKER_UNVERIFIED'],
 ['other attempt', e => {e.resourceMarker.attempt = '4'.repeat(24);}, 'A2H_A2G_RESOURCE_MARKER_UNVERIFIED'],
 ['later work', e => {e.summary.roles.mediator.status = 'PASS';}, 'A2H_A2G_SUMMARY_UNVERIFIED'],
 ['contradictory runtime receipt', e => {e.result.cleanup = 'REMOVED';}, 'A2H_A2G_PROBE_UNVERIFIED'],
 ['missing command', e => {e.commands.pop();}, 'A2H_A2G_COMMAND_ORDER_UNVERIFIED'],
 ['wrong CREATE ID', e => {e.commands[1].stdout = '4'.repeat(64);}, 'A2H_A2G_PROCESS_ID_UNVERIFIED'],
 ['wrong historical image', e => {
  const rows = JSON.parse(e.commands[8].stdout);
  rows[0].Image = 'sha256:' + '4'.repeat(64);
  e.commands[8].stdout = JSON.stringify(rows);
 }, 'OWNERSHIP_OR_IMAGE_UNKNOWN'],
 ['running removal target', e => {
  const rows = JSON.parse(e.commands[8].stdout);
  rows[0].State.Running = true;
  e.commands[8].stdout = JSON.stringify(rows);
 }, 'A2H_A2G_STOPPED_STATE_UNVERIFIED'],
 ['remove truncated ID', e => {e.commands[9].stdout = id.slice(0, 12);}, 'A2H_A2G_REMOVE_ACK_UNVERIFIED'],
 ['remove unexpected stderr', e => {e.commands[9].stderr = 'warning';}, 'A2H_A2G_REMOVE_ACK_UNVERIFIED'],
 ['absence wrong ID', e => {e.commands[10].stderr = 'error: no such object: ' + '4'.repeat(64);}, 'A2H_A2G_SAVED_ABSENCE_UNVERIFIED'],
 ['absence timed out', e => {e.commands[10].timedOut = true;}, 'A2H_A2G_SAVED_ABSENCE_UNVERIFIED']
]) {
 test('A2H rejects ' + name, () => {
  const evidence = fixture();
  mutate(evidence);
  assert.throws(() => verifySavedA2G(evidence), {code});
 });
}

test('A2H requires fresh approval with the private evidence digest', () => {
 const args = ['--execute-a2h-once', '--approve-two-base-probes-and-four-source-checks',
  '--approve-locked-npm-and-mediator-first-builds', '--approved-source-sha', revision,
  '--approved-a2g-evidence-sha256', id];
 assert.deepEqual(parseA2HApproval(args), {approved: revision, evidenceSha256: id});
 for (const bad of [[], args.slice(0, -1), ['--execute-a2g-once', ...args.slice(1)]]) {
  assert.throws(() => parseA2HApproval(bad), {code: 'A2H_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED'});
 }
 const session = new A2CSession({profile: 'A2H'});
 assert.equal(session.scope, A2H_SCOPE);
 assert.equal(session.prefix, 'oldx-a2h');
 assert.notEqual(A2H_MARKER, A2G_MARKER);
});
