import assert from 'node:assert/strict';
import test from 'node:test';
import {verifyHistoricalA2FReceipt, verifyHistoricalIndex} from './step05-stage-a2g-historical-cleanup.mjs';
import {sha} from './step05-stage-a2c-preflight.mjs';

const id = 'a'.repeat(64);
const attempt = 'b'.repeat(24);
const sourceRevision = '8fa97f6df9c20313861e4660e6966d57496f497e';
const imageId = 'sha256:' + 'c'.repeat(64);
const identity = {id, attempt, sourceRevision, imageId};
const target = {containerId: id, attempt, sourceRevision};
const scope = 'oldx.a2f.exact-stopped-cleanup.v1';

function receipts() {
 return {
  cleanupMarker: {...target, scope},
  before: {...target, imageId, status: 'STOPPED_IDENTITY_VERIFIED', production: 'OFF'},
  removed: {exitCode: 0, exactIdAcknowledged: true, stdoutSha256: sha(id), stderrSha256: sha('')},
  absent: {inspectExitCode: 1, absentExactId: true, stderrSha256: sha('Error: No such object: ' + id)},
  summary: {status: 'REMOVED_ABSENCE_CONFIRMED', originalStartFailure: 'PRESERVED',
   a2fMarker: 'CONSUMED', production: 'OFF', security: 'HOLD'}
 };
}

test('accepts the historical hash-only records and each exact absence response', () => {
 for (const prefix of ['Error: No such object: ', 'Error: No such container: ',
  'Error response from daemon: No such container: ']) {
  const saved = receipts();
  saved.absent.stderrSha256 = sha(prefix + id);
  assert.doesNotThrow(() => verifyHistoricalA2FReceipt(saved, identity));
 }
});

for (const [name, artifact, patch, code] of [
 ['missing cleanup marker', 'cleanupMarker', null, 'MARKER'],
 ['wrong marker scope', 'cleanupMarker', {scope: 'oldx.a2f.other'}, 'MARKER'],
 ['wrong marker attempt', 'cleanupMarker', {attempt: 'd'.repeat(24)}, 'MARKER'],
 ['wrong before source', 'before', {sourceRevision: 'd'.repeat(40)}, 'BEFORE'],
 ['wrong before ID', 'before', {containerId: 'd'.repeat(64)}, 'BEFORE'],
 ['wrong before image', 'before', {imageId: 'sha256:' + 'd'.repeat(64)}, 'BEFORE'],
 ['conflicting before image field', 'before', {image: 'sha256:' + 'd'.repeat(64)}, 'BEFORE'],
 ['unconfirmed stopped state', 'before', {status: 'STOP_NO_RETRY'}, 'BEFORE'],
 ['failed remove exit', 'removed', {exitCode: 1}, 'REMOVE'],
 ['nonboolean acknowledgment', 'removed', {exactIdAcknowledged: 1}, 'REMOVE'],
 ['short ID acknowledgment hash', 'removed', {stdoutSha256: sha(id.slice(0, 12))}, 'REMOVE'],
 ['nonempty removal stderr hash', 'removed', {stderrSha256: sha('warning')}, 'REMOVE'],
 ['unexpected raw field', 'removed', {stdout: id}, 'REMOVE'],
 ['missing absence flag', 'absent', {absentExactId: undefined}, 'ABSENCE'],
 ['wrong absence exit', 'absent', {inspectExitCode: 0}, 'ABSENCE'],
 ['other container absence', 'absent', {stderrSha256: sha('Error: No such container: ' + 'd'.repeat(64))}, 'ABSENCE'],
 ['extra absence text', 'absent', {stderrSha256: sha('Error: No such object: ' + id + '\ndenied')}, 'ABSENCE'],
 ['failed cleanup summary', 'summary', {status: 'STOP_NO_RETRY'}, 'SUMMARY'],
 ['unpreserved original START', 'summary', {originalStartFailure: 'UNKNOWN'}, 'SUMMARY'],
 ['wrong optional summary ID', 'summary', {containerId: 'd'.repeat(64)}, 'SUMMARY'],
 ['missing summary', 'summary', null, 'SUMMARY'],
]) {
 test('rejects ' + name, () => {
  const saved = receipts();
  saved[artifact] = patch === null ? undefined : {...saved[artifact], ...patch};
  assert.throws(() => verifyHistoricalA2FReceipt(saved, identity),
   {code: 'A2G_HISTORICAL_' + code + '_UNVERIFIED'});
 });
}

test('requires exact v2 index identity, artifact paths and digests', () => {
 const before = '/root/oldx-a2f-exact-stopped-cleanup-20261201/before.json';
 const marker = '/root/.oldx-step05-a2f-exact-stopped-cleanup-once-20261201';
 const snapshots = {[before]: sha('before'), [marker]: sha('marker')};
 const index = {schema: 'oldx.a2g.a2f-cleanup-index.v2', ...identity, artifacts: {...snapshots}};
 assert.doesNotThrow(() => verifyHistoricalIndex(index, identity, snapshots));
 for (const changed of [
  {...index, schema: 'oldx.a2g.a2f-cleanup-index.v1'},
  {...index, id: 'd'.repeat(64)},
  {...index, artifacts: {[before]: snapshots[before]}},
  {...index, artifacts: {...snapshots, [marker]: sha('modified marker')}},
  {...index, artifacts: {...snapshots, '/root/elsewhere': sha('extra')}}
 ]) {
  assert.throws(() => verifyHistoricalIndex(changed, identity, snapshots),
   {code: 'A2G_CLEANUP_INDEX_UNVERIFIED'});
 }
});
