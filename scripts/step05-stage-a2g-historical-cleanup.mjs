// Offline reader and index preparer for the original owner A2F cleanup receipts.
import {lstat, opendir, realpath} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {A2F_MARKER, A2F_SCOPE, privateJSON} from './step05-stage-a2f-control.mjs';
import {claimOnce, preserveSnapshots, requireAbsentMarker, sha} from './step05-stage-a2c-preflight.mjs';
import {must} from './step05-four-role-candidate-support.mjs';
import {validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';

export const CLEANUP_INDEX = '/root/.oldx-step05-a2f-cleanup-evidence-index.json';
const CLEANUP_DIRECTORY = '/root/oldx-a2f-exact-stopped-cleanup-20261201';
const CLEANUP_MARKER = '/root/.oldx-step05-a2f-exact-stopped-cleanup-once-20261201';
const CLEANUP_SCOPE = 'oldx.a2f.exact-stopped-cleanup.v1';
const INDEX_SCHEMA = 'oldx.a2g.a2f-cleanup-index.v2';
const OLD_APPROVAL = 'feda69fd2f671e776e7c5c438c67e2b58aa6984e';
const OLD_SOURCE = '8fa97f6df9c20313861e4660e6966d57496f497e';
const FULL_ID = /^[a-f0-9]{64}$/;
const OUTPUT_LIMIT = 1048576;

async function privateDirectory(path) {
 const state = await lstat(path);
 must(await realpath(path) === path && state.isDirectory() && state.uid === 0 &&
  !(state.mode & 0o077), 'A2G_PRIVATE_DIRECTORY_REQUIRED');
}

function hasExactKeys(value, keys) {
 return value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

export function verifyHistoricalA2FReceipt({cleanupMarker, before, removed, absent, summary}, identity) {
 const {id, attempt, sourceRevision, imageId} = identity;
 const sameTarget = record => record?.containerId === id && record.attempt === attempt &&
  record.sourceRevision === sourceRevision;
 const sameImage = record => {
  const fields = ['imageId', 'image'].filter(key => Object.hasOwn(record, key));
  return fields.length > 0 && fields.every(key => record[key] === imageId);
 };
 must(typeof id === 'string' && FULL_ID.test(id) && /^[a-f0-9]{24}$/.test(attempt) &&
  sourceRevision === OLD_SOURCE && /^sha256:[a-f0-9]{64}$/.test(imageId),
 'A2G_HISTORICAL_TARGET_UNVERIFIED');
 must(cleanupMarker?.scope === CLEANUP_SCOPE && sameTarget(cleanupMarker),
  'A2G_HISTORICAL_MARKER_UNVERIFIED');
 must(sameTarget(before) && sameImage(before) && before.status === 'STOPPED_IDENTITY_VERIFIED' &&
  before.production === 'OFF', 'A2G_HISTORICAL_BEFORE_UNVERIFIED');
 must(hasExactKeys(removed, ['exitCode', 'exactIdAcknowledged', 'stdoutSha256', 'stderrSha256']) &&
  removed.exitCode === 0 && removed.exactIdAcknowledged === true &&
  removed.stdoutSha256 === sha(id) && removed.stderrSha256 === sha(''),
 'A2G_HISTORICAL_REMOVE_UNVERIFIED');
 const absentHashes = ['Error: No such object: ', 'Error: No such container: ',
  'Error response from daemon: No such container: '].map(prefix => sha(prefix + id));
 must(hasExactKeys(absent, ['inspectExitCode', 'absentExactId', 'stderrSha256']) &&
  absent.inspectExitCode === 1 && absent.absentExactId === true &&
  absentHashes.includes(absent.stderrSha256), 'A2G_HISTORICAL_ABSENCE_UNVERIFIED');
 must(summary?.status === 'REMOVED_ABSENCE_CONFIRMED' && summary.originalStartFailure === 'PRESERVED' &&
  summary.a2fMarker === 'CONSUMED' && summary.production === 'OFF' && summary.security === 'HOLD' &&
  Object.entries({containerId: id, attempt, sourceRevision, imageId, image: imageId, scope: CLEANUP_SCOPE})
   .every(([key, value]) => !Object.hasOwn(summary, key) || summary[key] === value),
 'A2G_HISTORICAL_SUMMARY_UNVERIFIED');
}

async function readHistoricalA2FCleanup() {
 const snapshots = Object.create(null);
 async function record(path, limit = OUTPUT_LIMIT) {
  const entry = await privateJSON(path, limit);
  snapshots[path] = entry.sha256;
  return entry.value;
 }
 const marker = await record(A2F_MARKER, 4096);
 must(marker.scope === A2F_SCOPE && marker.approvedCodeRevision === OLD_APPROVAL &&
  marker.sourceRevision === OLD_SOURCE && /^[a-f0-9]{24}$/.test(marker.attempt ?? ''),
 'A2G_ORIGINAL_A2F_MARKER_UNVERIFIED');
 const directory = '/root/oldx-stage-a2f-' + marker.attempt;
 await privateDirectory(directory);
 const summary = await record(directory + '/summary.json');
 const probe = summary.preflight?.baseProbes?.runtime;
 must(summary.scope === marker.scope && summary.approvedCodeRevision === OLD_APPROVAL &&
  summary.sourceRevision === OLD_SOURCE && summary.phase === 'PINNED_CACHED_BASES' &&
  summary.status === 'STOP_NO_RETRY' && summary.production === 'OFF' && summary.security === 'HOLD' &&
  probe?.kind === 'node' && probe.status === 'FAILED' && probe.cleanup === 'UNKNOWN' &&
  probe.primaryFailure === 'A2C_BASE_RUNTIME_START_EXIT_NONZERO' &&
  FULL_ID.test(probe.containerId ?? '') &&
  /^sha256:[a-f0-9]{64}$/.test(probe.imageId ?? '') &&
  probe.imageId === summary.preflight.baseAcquisition?.runtime?.id &&
  Object.keys(summary.preflight.baseProbes).length === 1 &&
  ['mediator', 'gateway', 'backend', 'reader'].every(role => summary.roles?.[role]?.status === 'NOT_ATTEMPTED'),
 'A2G_ORIGINAL_A2F_STOP_UNVERIFIED');
 const files = [];
 for await (const entry of await opendir(directory)) {
  must(files.length < 512, 'A2G_ORIGINAL_DIRECTORY_BOUND');
  files.push(entry.name);
 }
 async function originalCommand(suffix) {
  const matches = files.filter(name => new RegExp('^command-[0-9]{4}-base-runtime-' + suffix + '\\.json$').test(name));
  must(matches.length === 1, 'A2G_ORIGINAL_COMMAND_UNVERIFIED');
  const receipt = await record(directory + '/' + matches[0]);
  must(receipt.stage === 'base-runtime-' + suffix, 'A2G_ORIGINAL_COMMAND_UNVERIFIED');
  return receipt;
 }
 const created = await originalCommand('CREATE');
 validateProcessCompletion(created, {limit: OUTPUT_LIMIT});
 const id = probe.containerId;
 must(created.stdout.trim() === id, 'A2G_ORIGINAL_CREATE_ID_DRIFT');
 const start = await originalCommand('START');
 must(start.code === 1 && start.timedOut === false && start.overflow === false &&
  typeof start.stderr === 'string' && sha(start.stderr).startsWith('1470b564d836') &&
  start.stderr.includes('compression cannot be enabled when max file count is 1'),
 'A2G_ORIGINAL_START_UNVERIFIED');

 await privateDirectory(CLEANUP_DIRECTORY);
 const identity = {id, attempt: marker.attempt, sourceRevision: marker.sourceRevision, imageId: probe.imageId};
 verifyHistoricalA2FReceipt({
  cleanupMarker: await record(CLEANUP_MARKER, 4096),
  before: await record(CLEANUP_DIRECTORY + '/before.json'),
  removed: await record(CLEANUP_DIRECTORY + '/remove.json'),
  absent: await record(CLEANUP_DIRECTORY + '/after.json'),
  summary: await record(CLEANUP_DIRECTORY + '/summary.json')
 }, identity);
 return {identity, snapshots};
}

function indexFor(identity, snapshots) {
 return {schema: INDEX_SCHEMA, ...identity, artifacts: snapshots};
}

export function verifyHistoricalIndex(index, identity, snapshots) {
 const expected = indexFor(identity, snapshots);
 must(hasExactKeys(index, Object.keys(expected)) &&
  Object.keys(expected).filter(key => key !== 'artifacts').every(key => index[key] === expected[key]) &&
  hasExactKeys(index.artifacts, Object.keys(snapshots)) &&
  Object.entries(snapshots).every(([path, digest]) => index.artifacts[path] === digest),
 'A2G_CLEANUP_INDEX_UNVERIFIED');
}

export async function verifyA2FCleanup() {
 const {value, sha256} = await privateJSON(CLEANUP_INDEX, 8192);
 const {identity, snapshots} = await readHistoricalA2FCleanup();
 verifyHistoricalIndex(value, identity, snapshots);
 return {id: identity.id, imageId: identity.imageId, snapshots: {...snapshots, [CLEANUP_INDEX]: sha256}};
}

async function prepareIndex(args) {
 must(args.length === 1 && args[0] === '--prepare-private-index',
  'A2G_INDEX_EXPLICIT_MODE_REQUIRED');
 must(process.getuid?.() === 0 && process.platform === 'linux' &&
  process.env.WSL_DISTRO_NAME === 'OLDX-Ubuntu-24.04', 'A2G_INDEX_ROOT_WSL_REQUIRED');
 await requireAbsentMarker(CLEANUP_INDEX);
 await privateDirectory('/root');
 const {identity, snapshots} = await readHistoricalA2FCleanup();
 await preserveSnapshots(snapshots);
 await claimOnce(CLEANUP_INDEX, indexFor(identity, snapshots));
 console.log(JSON.stringify({status: 'PRIVATE_INDEX_CREATED', production: 'OFF', security: 'HOLD'}));
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
 try {
  await prepareIndex(process.argv.slice(2));
 } catch (error) {
  console.log(JSON.stringify({status: 'STOP', code: safeCode(error), production: 'OFF', security: 'HOLD'}));
  process.exitCode = 1;
 }
}
