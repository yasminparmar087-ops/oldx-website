import assert from 'node:assert/strict';
import test from 'node:test';
import {A2J_MARKER, A2J_SCOPE, verifyA2IBuildStop, verifyReusableBase} from './step05-stage-a2j-control.mjs';
import {parseA2JApproval} from './step05-stage-a2j-once.mjs';
import {A2I_MARKER, A2I_SCOPE} from './step05-stage-a2i-control.mjs';
import {A2D_BASES} from './step05-stage-a2d-bases.mjs';
import {NODE_ARGS} from './step05-stage-a2f-control.mjs';
import {classifyPlainFailure} from './step05-stage-a2c-evidence.mjs';
import {BUILDER_LOCAL_ID, BUILDER_INDEX_DIGEST} from './step05-builder-container-identity.mjs';
import {A2CSession} from './step05-stage-a2c-session.mjs';

const revision = '59b457db1c0c6756e8717b6425dcc06a2c0a88cd';
const marker = {scope: A2I_SCOPE, sourceRevision: revision, approvedCodeRevision: revision, attempt: 'a'.repeat(24)};
const id = 'b'.repeat(64), digest = 'c'.repeat(64);
const command = (stage, stdout, code = 0, stderr = '') => ({stage, stdout, code, stderr, timedOut: false, overflow: false});

function savedBase(name) {
 const builder = name === 'builder', role = 'base-' + name, ref = A2D_BASES[name].ref;
 const image = builder ? BUILDER_LOCAL_ID : 'sha256:' + digest;
 const node = {major: 24, minor: 22, patch: 3};
 const probe = {status: 'PASS', kind: 'node', primaryFailure: null, cleanup: 'REMOVED', result: node,
  shutdown: {exit: 0, oom: false}, main: {running: false, exit: 0, oom: false},
  containerId: id, imageId: image, dockerLookupRef: ref};
 const state = {Id: id, Name: '/oldx-a2i-' + role + '-' + marker.attempt,
  Image: builder ? BUILDER_INDEX_DIGEST : image,
  Config: {Image: ref, User: '65532:65532', Env: ['OLDX_H2AH_ENABLED=false'],
   Entrypoint: [builder ? '/usr/local/bin/node' : '/nodejs/bin/node'], Cmd: NODE_ARGS,
   Labels: {'oldx.repair.attempt': marker.attempt, 'oldx.repair.role': role,
    'oldx.a2c.scope': A2I_SCOPE, 'oldx.a2c.source': revision}},
  HostConfig: {NetworkMode: 'none', ReadonlyRootfs: true, PortBindings: {}, PidsLimit: 128, Memory: 805306368,
   MemorySwap: 805306368, NanoCpus: 1000000000, CapDrop: ['ALL'], SecurityOpt: ['no-new-privileges'],
   RestartPolicy: {Name: 'no'}, LogConfig: {Type: 'local', Config: {'max-size': '1m', 'max-file': '1', compress: 'false'}}},
  Mounts: [], State: {Status: 'exited', Running: false, Paused: false, Restarting: false, Dead: false, OOMKilled: false, ExitCode: 0}};
 return [name, marker, {id: image, expectedImageId: image, platform: 'linux/amd64', repositoryDigest: ref, dockerLookupRef: ref},
  probe, {scope: marker.scope, attempt: marker.attempt}, structuredClone(probe), structuredClone(probe), [
   command(name + '-BASE-IDENTITY', JSON.stringify([{Id: image, Os: 'linux', Architecture: 'amd64', RepoDigests: [ref], Config: {}}])),
   command(role + '-CREATE', id + '\n'),
   command(role + '-LOGS', JSON.stringify({schema: 'oldx.a2c.node.v1', node: '24.22.3', uid: 65532, gid: 65532})),
   command(role + '-INSPECT', JSON.stringify([state])),
   command(role + '-REMOVE', id + '\n'),
   command(role + '-ABSENT-INSPECT', '[]\n', 1, 'error: no such object: ' + id + '\n')
  ]];
}

test('both historical bases require matching amd64 image, nonroot logs and exact removal', () => {
 for (const name of ['runtime', 'builder']) {
  const {base, probe} = verifyReusableBase(...savedBase(name));
  assert.equal(base.id, probe.imageId);
  assert.equal(base.node.minor, 22);
 }
});

for (const [label, index, patch] of [
 ['different full ID absence', 5, {stderr: 'error: no such object: ' + digest}],
 ['partial remove acknowledgment', 4, {stdout: id.slice(0, 12)}],
 ['unsupported Node version', 2, {stdout: JSON.stringify({schema: 'oldx.a2c.node.v1', node: '24.1.0', uid: 65532, gid: 65532})}]
]) {
 test('rejects retained base evidence with ' + label, () => {
  const args = savedBase('builder');
  Object.assign(args.at(-1)[index], patch);
  assert.throws(() => verifyReusableBase(...args));
 });
}

function buildStop() {
 const build = command('mediator-BUILD',
  "#9 0.10 Error: Cannot find module '/app/scripts/step05-four-role-image-import-check.mjs'\n#9 0.10 code: 'MODULE_NOT_FOUND'\nDockerfile.mediator:104\n", 1);
 const pass = {status: 'PASS', cleanup: 'REMOVED', primaryFailure: null, shutdown: {exit: 0, oom: false}};
 const ready = {exitCode: 0, timedOut: false, overflow: false};
 const mediator = {status: 'FAILED', buildExit: 1, imageId: null, runtime: {status: 'NOT_RUN', cleanup: 'NOT_CREATED'},
  failure: classifyPlainFailure(build, 'mediator')};
 const summary = {...marker, status: 'STOP_NO_RETRY', phase: 'MEDIATOR_CANARY', failure: 'A2C_MEDIATOR_STOP_NO_LATER_BUILDS',
  production: 'OFF', security: 'HOLD', roles: {mediator, gateway: {status: 'NOT_ATTEMPTED'},
   backend: {status: 'NOT_ATTEMPTED'}, reader: {status: 'NOT_ATTEMPTED'}},
  preflight: {markerFreeAdmission: {passed: true}, a2hBuilderCleanupSha256: digest, baseProbes: {runtime: pass, builder: pass},
   dependencies: {mediator: ready, backend: ready}, sourceChecks: {mediator: pass, gateway: pass, backend: pass, reader: pass}}};
 return [marker, summary, {scope: A2I_SCOPE, attempt: marker.attempt}, structuredClone(mediator), build];
}

test('accepts only the recorded Mediator entrypoint STOP, preserving later roles', () => {
 assert.doesNotThrow(() => verifyA2IBuildStop(...buildStop()));
 const wrongFile = buildStop();
 wrongFile.at(-1).stdout = wrongFile.at(-1).stdout.replace('step05-four-role-image-import-check.mjs', 'unrelated.mjs');
 assert.throws(() => verifyA2IBuildStop(...wrongFile), {code: 'A2J_A2I_ENTRYPOINT_ERROR_UNVERIFIED'});
 const later = buildStop();
 later[1].roles.gateway.status = 'PASS';
 assert.throws(() => verifyA2IBuildStop(...later), {code: 'A2J_A2I_SUMMARY_UNVERIFIED'});
});

test('A2J is default OFF with a distinct marker, scope and evidence approval', () => {
 const args = ['--execute-a2j-once', '--approve-reverified-bases-and-four-fresh-source-checks',
  '--approve-locked-npm-and-mediator-first-builds', '--approved-source-sha', revision,
  '--approved-a2i-evidence-sha256', digest];
 assert.deepEqual(parseA2JApproval(args), {approved: revision, evidenceSha256: digest});
 for (const bad of [[], args.slice(0, -1), ['--execute-a2i-once', ...args.slice(1)]]) {
  assert.throws(() => parseA2JApproval(bad), {code: 'A2J_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED'});
 }
 assert.notEqual(A2J_MARKER, A2I_MARKER);
 assert.equal(new A2CSession({profile: 'A2J'}).scope, A2J_SCOPE);
});
