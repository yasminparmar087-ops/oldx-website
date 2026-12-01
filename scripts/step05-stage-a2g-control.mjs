import {lstat, readdir, realpath} from 'node:fs/promises';
import {dirname} from 'node:path';
import {A2F_MARKER, A2F_SCOPE, preflightA2F, privateJSON} from './step05-stage-a2f-control.mjs';
import {hashFile, requireAbsentMarker, sha} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must} from './step05-four-role-candidate-support.mjs';
import {validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';

export const A2G_SCOPE = 'oldx.stage-a2g.cached-bases.mediator-first.v1';
export const A2G_MARKER = '/root/.oldx-step05-stage-a2g-once-20261201';
export const CLEANUP_INDEX = '/root/.oldx-step05-a2f-cleanup-evidence-index.json';
const OLD_APPROVAL = 'feda69fd2f671e776e7c5c438c67e2b58aa6984e';
const OLD_SOURCE = '8fa97f6df9c20313861e4660e6966d57496f497e';
const FULL_ID = /^[a-f0-9]{64}$/;
const OUTPUT_LIMIT = 1048576;

async function privateDirectory(path) {
 const state = await lstat(path);
 must(await realpath(path) === path && state.isDirectory() && state.uid === 0 &&
  !(state.mode & 0o077), 'A2G_PRIVATE_DIRECTORY_REQUIRED');
}

export function verifyCleanupResults(removed, absent, id) {
 must(FULL_ID.test(id) && removed?.stderr === '', 'A2G_REMOVAL_ACK_UNVERIFIED');
 validateProcessCompletion(removed, {limit: OUTPUT_LIMIT});
 must(removed.stdout.trim() === id, 'A2G_REMOVAL_ACK_UNVERIFIED');
 must(confirmedContainerAbsent(absent, id), 'A2G_SAVED_ABSENCE_UNVERIFIED');
}

export async function verifyA2FCleanup() {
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
 const files = await readdir(directory);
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

 const index = await record(CLEANUP_INDEX, 8192);
 must(index.schema === 'oldx.a2g.a2f-cleanup-index.v1' && index.attempt === marker.attempt &&
  index.containerId === id && Object.keys(index).length === 6, 'A2G_CLEANUP_INDEX_UNVERIFIED');
 async function pinnedArtifact(entry, isMarker = false) {
  const path = entry?.path;
  must(typeof path === 'string' && /^\/root\/(?:[.a-zA-Z0-9_-]+\/)*[.a-zA-Z0-9_-]+$/.test(path) &&
   !path.split('/').some(part => part === '.' || part === '..') &&
   path !== A2G_MARKER && !Object.hasOwn(snapshots, path) &&
   FULL_ID.test(entry.sha256 ?? ''), 'A2G_CLEANUP_ARTIFACT_PATH');
  await privateDirectory(dirname(path));
  if (!isMarker) {
   const result = await record(path);
   must(snapshots[path] === entry.sha256, 'A2G_CLEANUP_ARTIFACT_HASH');
   return result;
  }
  const state = await lstat(path);
  must(state.isFile() && state.uid === 0 && !(state.mode & 0o077) && state.size <= 4096 &&
   await hashFile(path) === entry.sha256, 'A2G_CLEANUP_MARKER_UNVERIFIED');
  snapshots[path] = entry.sha256;
 }
 await pinnedArtifact(index.cleanupMarker, true);
 const removed = await pinnedArtifact(index.removal);
 const absent = await pinnedArtifact(index.absence);
 verifyCleanupResults(removed, absent, id);
 return {id, imageId: probe.imageId, snapshots};
}

export async function requireCurrentA2FAbsence(inspect, id) {
 must(FULL_ID.test(id) && confirmedContainerAbsent(
  await inspect(['container', 'inspect', id]), id), 'A2G_CURRENT_A2F_ABSENCE_UNVERIFIED');
}

export async function preflightA2G({approved, root} = {}) {
 await requireAbsentMarker(A2G_MARKER);
 const admission = await preflightA2F({approved, root, forA2G: true});
 admission.report.scope = A2G_SCOPE;
 if (!admission.ready) return admission;
 const cleanup = await verifyA2FCleanup();
 must(cleanup.imageId === admission.bases.runtime.id, 'A2G_ORIGINAL_RUNTIME_ID_DRIFT');
 await requireCurrentA2FAbsence(args => boundedCommand(admission.docker.path, args, {
  env: admission.history.dockerEnv, timeout: 30000, limit: OUTPUT_LIMIT
 }), cleanup.id);
 Object.assign(admission.proofs.snapshots, cleanup.snapshots);
 return admission;
}
