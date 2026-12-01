import assert from 'node:assert/strict';
import test from 'node:test';
import {A2G_MARKER, A2G_SCOPE, requireCurrentA2FAbsence, verifyCleanupResults} from './step05-stage-a2g-control.mjs';
import {A2F_MARKER} from './step05-stage-a2f-control.mjs';
import {A2CSession} from './step05-stage-a2c-session.mjs';
import {parseA2GApproval} from './step05-stage-a2g-once.mjs';
import {verifySessionPolicy} from './step05-four-role-candidate-support.mjs';

const id = 'a'.repeat(64);
const revision = 'b'.repeat(40);
const result = (code, stdout, stderr) => ({code, stdout, stderr, timedOut: false, overflow: false});
const removed = result(0, id + '\n', '');
const absent = result(1, '[]\n', 'Error: No such object: ' + id + '\n');
const flags = ['--execute-a2g-once', '--approve-two-base-probes-and-four-source-checks',
 '--approve-locked-npm-and-mediator-first-builds', '--approved-source-sha', revision];

test('A2G CLI rejects a default invocation', () => {
 assert.throws(() => parseA2GApproval([]), {code: 'A2G_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED'});
});

test('A2G requires both approval scopes and rejects the old command', () => {
 assert.equal(parseA2GApproval(flags), revision);
 for (const invalid of [flags.slice(0, -1), flags.filter((_, i) => i !== 2),
  ['--execute-a2f-once', ...flags.slice(1)], [...flags, '--force']]) {
  assert.throws(() => parseA2GApproval(invalid), {code: 'A2G_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED'});
 }
});

test('A2G session uses its own namespace', () => {
 const session = new A2CSession({profile: 'A2G'});
 assert.notEqual(A2G_MARKER, A2F_MARKER);
 assert.equal(session.prefix, 'oldx-a2g');
 assert.equal(session.scope, A2G_SCOPE);
});

test('A2G accepts an exact historical removal and absence pair', () => {
 assert.doesNotThrow(() => verifyCleanupResults(removed, absent, id));
});

for (const [name, ack, after] of [
 ['partial acknowledgment', {...removed, stdout: id.slice(0, 12)}, absent],
 ['contradictory removal stderr', {...removed, stderr: 'Error: denied'}, absent],
 ['removal timeout', {...removed, timedOut: true}, absent],
 ['different absent target', removed, {...absent, stderr: 'Error: No such object: ' + revision}],
 ['ambiguous absent output', removed, {...absent, stdout: '{}'}],
 ['incomplete absence output', removed, {...absent, overflow: true}],
]) {
 test('A2G rejects ' + name, () => assert.throws(() => verifyCleanupResults(ack, after, id)));
}

test('A2G checks current absence using only the original full container ID', async () => {
 const calls = [];
 await requireCurrentA2FAbsence(async args => {calls.push(args); return absent;}, id);
 assert.deepEqual(calls, [['container', 'inspect', id]]);
});

test('A2G blocks a currently present target despite historical absence', async () => {
 await assert.rejects(requireCurrentA2FAbsence(async () => result(0, '[{}]', ''), id),
  {code: 'A2G_CURRENT_A2F_ABSENCE_UNVERIFIED'});
});

test('A2G scope uses the strict three-option logging verifier', () => {
 const logOptions = {'max-size': '1m', 'max-file': '1', compress: 'false'};
 const state = {HostConfig: {RestartPolicy: {Name: 'no'}, LogConfig: {Type: 'local', Config: logOptions}},
  Config: {Labels: {'oldx.a2c.scope': A2G_SCOPE, 'oldx.a2c.source': revision}}};
 const expected = {scope: A2G_SCOPE, source: revision};
 assert.doesNotThrow(() => verifySessionPolicy(state, expected));
 delete logOptions.compress;
 assert.throws(() => verifySessionPolicy(state, expected), {code: 'A2C_CONTAINER_POLICY_DRIFT'});
});

test('A2G never releases Gateway after Mediator cleanup fails', async () => {
 const session = new A2CSession({profile: 'A2G'});
 const contexts = {};
 Object.assign(session, {preflightAuthorized: true, permitContexts: contexts,
  beforeBuild: async role => { assert.equal(role, 'mediator'); },
  buildAndRuntime: async () => ({status: 'PASS', buildExit: 0, configVerified: true,
   imageId: 'sha256:' + id, runtime: {kind: 'runtime', status: 'PASS', primaryFailure: null,
    cleanup: 'UNKNOWN', shutdown: {exit: 0, oom: false}, main: {oom: false}}})});
 await assert.rejects(session.candidates(contexts), {code: 'A2C_MEDIATOR_STOP_NO_LATER_BUILDS'});
});
