import {lstat, realpath} from 'node:fs/promises';
import {isDeepStrictEqual} from 'node:util';
import {A2G_MARKER, A2G_SCOPE, preflightCachedWithA2FCleanup} from './step05-stage-a2g-control.mjs';
import {NODE_ARGS, privateJSON, inspectOne} from './step05-stage-a2f-control.mjs';
import {BASES, requireAbsentMarker, sha, validateNodeProbe} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must, verifyContainer, verifySessionPolicy} from './step05-four-role-candidate-support.mjs';
import {strictJSONObject, validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
import {verifyA2EImage} from './step05-stage-a2e-bases.mjs';
import {pinnedBasePair} from './step05-pinned-base-reference.mjs';
import {ROLES} from './step05-four-role-package-policy.mjs';

export const A2H_SCOPE = 'oldx.stage-a2h.cached-bases.mediator-first.v1';
export const A2H_MARKER = '/root/.oldx-step05-stage-a2h-once-20261201';
const A2G_REVISION = '34cba4eefded3b19c0779f12a4cd66912086ee95';
const LIMIT = 1048576;
const STAGES = ['runtime-BASE-IDENTITY', ...['CREATE', 'INSPECT', 'START', 'WAIT', 'LOGS',
 'INSPECT', 'INSPECT', 'INSPECT', 'REMOVE', 'ABSENT-INSPECT'].map(stage => 'base-runtime-' + stage)];

function validateA2GMarker(marker) {
 must(marker?.scope === A2G_SCOPE && marker.sourceRevision === A2G_REVISION &&
  marker.approvedCodeRevision === A2G_REVISION && /^[a-f0-9]{24}$/.test(marker.attempt ?? ''),
 'A2H_A2G_MARKER_UNVERIFIED');
}

export function verifySavedA2G({marker, resourceMarker, summary, runtime, result, commands}) {
 validateA2GMarker(marker);
 const {attempt, sourceRevision, scope} = marker;
 must(resourceMarker?.scope === scope && resourceMarker.attempt === attempt,
  'A2H_A2G_RESOURCE_MARKER_UNVERIFIED');
 const probe = summary?.preflight?.baseProbes?.runtime;
 must(summary?.scope === scope && summary.sourceRevision === sourceRevision &&
  summary.approvedCodeRevision === sourceRevision && summary.status === 'STOP_NO_RETRY' &&
  summary.phase === 'PINNED_CACHED_BASES' && summary.failure === 'A2C_CLEANUP_UNKNOWN' &&
  summary.production === 'OFF' && summary.security === 'HOLD' &&
  summary.preflight.markerFreeAdmission?.passed === true &&
  Object.keys(summary.preflight.baseProbes ?? {}).length === 1 &&
  ROLES.every(role => summary.roles?.[role]?.status === 'NOT_ATTEMPTED'),
 'A2H_A2G_SUMMARY_UNVERIFIED');
 must(probe?.kind === 'node' && probe.status === 'FAILED' && probe.cleanup === 'UNKNOWN' &&
  probe.primaryFailure === 'A2C_CLEANUP_UNKNOWN' &&
  probe.cleanupFailure === 'A2C_REMOVAL_ABSENCE_UNVERIFIED' &&
  probe.shutdown?.exit === 0 && probe.shutdown.oom === false &&
  probe.main?.running === false && probe.main.exit === 0 && probe.main.oom === false &&
  isDeepStrictEqual(probe, runtime) && isDeepStrictEqual(probe, result),
 'A2H_A2G_PROBE_UNVERIFIED');
 const {containerId: id, imageId: image} = probe;
 const base = summary.preflight.baseAcquisition?.runtime;
 const pair = pinnedBasePair('runtime', image);
 must(typeof id === 'string' && /^[a-f0-9]{64}$/.test(id) &&
  base?.id === image && base.expectedImageId === image && base.platform === 'linux/amd64' &&
  base.dockerLookupRef === pair.dockerLookupRef && base.repositoryDigest === pair.dockerLookupRef &&
  probe.dockerLookupRef === pair.dockerLookupRef, 'A2H_A2G_PINNED_IDENTITY_UNVERIFIED');
 must(Array.isArray(commands) && commands.length === STAGES.length &&
  STAGES.every((stage, index) => commands[index]?.stage === stage),
 'A2H_A2G_COMMAND_ORDER_UNVERIFIED');
 const [baseInspect, created, , started, waited, logs, , , stopped, removed, absent] = commands;
 for (const command of commands.slice(0, -1)) validateProcessCompletion(command, {limit: LIMIT});
 verifyA2EImage(baseInspect, 'runtime', image);
 must(created.stdout.trim() === id && started.stdout.trim() === id && waited.stdout.trim() === '0',
  'A2H_A2G_PROCESS_ID_UNVERIFIED');
 const observed = strictJSONObject(logs.stdout);
 must(isDeepStrictEqual(validateNodeProbe(observed), probe.result), 'A2H_A2G_NODE_EVIDENCE_UNVERIFIED');
 for (const index of [2, 6, 7, 8]) {
  const state = inspectOne(commands[index]);
  must(state?.Name === '/oldx-a2g-base-runtime-' + attempt, 'A2H_A2G_CONTAINER_NAME_UNVERIFIED');
  verifyContainer(state, {id, image, attempt, role: 'base-runtime'});
  verifySessionPolicy(state, {scope, source: sourceRevision, nodePath: BASES.runtime.node, args: NODE_ARGS});
  if (commands[index] === stopped) {
   const s = state.State;
   must(s?.Status === 'exited' && s.Running === false && s.Paused === false &&
    s.Restarting === false && s.Dead === false && s.OOMKilled === false && s.ExitCode === 0,
   'A2H_A2G_STOPPED_STATE_UNVERIFIED');
  }
 }
 must(removed.stdout.trim() === id && removed.stderr === '', 'A2H_A2G_REMOVE_ACK_UNVERIFIED');
 must(confirmedContainerAbsent(absent, id) && absent.stdout.trim() === '[]' &&
  absent.stderr.trim() === 'error: no such object: ' + id, 'A2H_A2G_SAVED_ABSENCE_UNVERIFIED');
 return {id, image};
}

export async function readA2GEvidence() {
 must(process.getuid?.() === 0 && process.platform === 'linux' &&
  process.env.WSL_DISTRO_NAME === 'OLDX-Ubuntu-24.04', 'A2H_ROOT_WSL_REQUIRED');
 const snapshots = Object.create(null);
 async function record(path, limit = LIMIT) {
  const {value, sha256} = await privateJSON(path, limit);
  snapshots[path] = sha256;
  return value;
 }
 const marker = await record(A2G_MARKER, 4096);
 validateA2GMarker(marker);
 const directory = '/root/oldx-stage-a2g-' + marker.attempt;
 const state = await lstat(directory);
 must(state.isDirectory() && state.uid === 0 && !(state.mode & 0o077) &&
  await realpath(directory) === directory, 'A2H_A2G_EVIDENCE_DIRECTORY_UNVERIFIED');
 const evidence = {
  marker,
  resourceMarker: await record(directory + '/base-runtime-runtime.marker', 4096),
  summary: await record(directory + '/summary.json'),
  runtime: await record(directory + '/base-runtime-runtime.json'),
  result: await record(directory + '/base-runtime-result.json'),
  commands: []
 };
 for (const [index, stage] of STAGES.entries()) {
  const filename = 'command-' + String(index + 1).padStart(4, '0') + '-' + stage + '.json';
  evidence.commands.push(await record(directory + '/' + filename));
 }
 return {...verifySavedA2G(evidence), snapshots, digest: sha(JSON.stringify(Object.entries(snapshots).sort()))};
}

export async function preflightA2H({approved, root, evidenceSha256} = {}) {
 await requireAbsentMarker(A2H_MARKER);
 return preflightCachedWithA2GAbsence({approved, root, evidenceSha256, scope: A2H_SCOPE});
}

export async function preflightCachedWithA2GAbsence({approved, root, evidenceSha256, scope}) {
 must(/^[a-f0-9]{64}$/.test(evidenceSha256 ?? ''), 'A2H_A2G_EVIDENCE_PIN_REQUIRED');
 const old = await readA2GEvidence();
 must(old.digest === evidenceSha256, 'A2H_A2G_EVIDENCE_PIN_MISMATCH');
 const admission = await preflightCachedWithA2FCleanup({approved, root, scope});
 if (!admission.ready) return admission;
 must(old.image === admission.bases.runtime.id, 'A2H_A2G_CACHED_IMAGE_DRIFT');
 const absence = await boundedCommand(admission.docker.path, ['container', 'inspect', old.id], {
  env: admission.history.dockerEnv, timeout: 30000, limit: LIMIT
 });
 must(confirmedContainerAbsent(absence, old.id), 'A2H_A2G_CURRENT_ABSENCE_UNVERIFIED');
 Object.assign(admission.proofs.snapshots, old.snapshots);
 return admission;
}
