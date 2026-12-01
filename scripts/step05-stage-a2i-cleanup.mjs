import {lstat, realpath, opendir} from 'node:fs/promises';
import {isDeepStrictEqual} from 'node:util';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {A2H_MARKER, A2H_SCOPE} from './step05-stage-a2h-control.mjs';
import {NODE_ARGS, inspectOne, localDaemon, privateJSON, readA2FHistory, sourceIdentity} from './step05-stage-a2f-control.mjs';
import {BASES, claimOnce, hashFile, preserveSnapshots, requireAbsentMarker, sha} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must, verifySessionPolicy} from './step05-four-role-candidate-support.mjs';
import {validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
import {A2D_BASES, validateDockerPlatformAPI} from './step05-stage-a2d-bases.mjs';
import {BUILDER_INDEX_DIGEST, BUILDER_INSPECT_ARGS, BUILDER_LOCAL_ID, verifyBuilderContainer, verifyBuilderVariant} from './step05-builder-container-identity.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {ROLES} from './step05-four-role-package-policy.mjs';

const A2H_REVISION = '985a9168513749854f5a1db96d2df8953ba0a449';
const ATTEMPT = '3e1906e8431065975e081182';
export const CLEANUP_SCOPE = 'oldx.a2h.exact-builder-stopped-cleanup.v1';
const MARKER = '/root/.oldx-step05-a2h-builder-cleanup-once-20261201';
const DIRECTORY = '/root/oldx-a2h-builder-cleanup-20261201';
const LIMIT = 1048576;
const DIGEST = /^[a-f0-9]{64}$/;
const SHA = /^[a-f0-9]{40}$/;
const MISMATCH = 'A2C_OWNERSHIP_OR_IMAGE_UNKNOWN';
const STAGES = ['builder-BASE-IDENTITY', 'base-builder-CREATE', 'base-builder-INSPECT', 'base-builder-INSPECT'];
const recordDigest = snapshots => sha(JSON.stringify(Object.entries(snapshots).sort()));

async function privateDirectory(path) {
 const state = await lstat(path);
 must(state.isDirectory() && state.uid === 0 && !(state.mode & 0o077) &&
  await realpath(path) === path, 'A2I_PRIVATE_DIRECTORY_UNVERIFIED');
}

function privateReader(snapshots) {
 return async (path, limit = LIMIT) => {
  const entry = await privateJSON(path, limit);
  snapshots[path] = entry.sha256;
  return entry.value;
 };
}

export function verifyStoppedBuilder(state, id, proof) {
 must(state?.Name === '/oldx-a2h-base-builder-' + ATTEMPT, 'A2I_RETAINED_BUILDER_NAME');
 verifyBuilderContainer(state, {id, image: BUILDER_LOCAL_ID, attempt: ATTEMPT,
  role: 'base-builder', dockerLookupRef: A2D_BASES.builder.ref}, proof);
 verifySessionPolicy(state, {scope: A2H_SCOPE, source: A2H_REVISION, nodePath: BASES.builder.node, args: NODE_ARGS});
 const s = state.State;
 must(['created', 'exited'].includes(s?.Status) && s.Running === false && s.Paused === false &&
  s.Restarting === false && s.Dead === false && s.OOMKilled === false && s.ExitCode === 0,
 'A2I_RETAINED_BUILDER_NOT_SAFE_STOPPED');
 return state;
}

export function verifySavedBuilder({marker, resourceMarker, summary, runtime, result, commands}) {
 must(marker?.scope === A2H_SCOPE && marker.attempt === ATTEMPT &&
  marker.sourceRevision === A2H_REVISION && marker.approvedCodeRevision === A2H_REVISION &&
  resourceMarker?.scope === A2H_SCOPE && resourceMarker.attempt === ATTEMPT, 'A2I_A2H_MARKER_UNVERIFIED');
 const preflight = summary?.preflight;
 const probe = preflight?.baseProbes?.builder;
 const priorRuntime = preflight?.baseProbes?.runtime;
 const variant = preflight?.baseAcquisition?.builder;
 must(summary?.scope === A2H_SCOPE && summary.sourceRevision === A2H_REVISION &&
  summary.approvedCodeRevision === A2H_REVISION && summary.status === 'STOP_NO_RETRY' &&
  summary.phase === 'PINNED_CACHED_BASES' && summary.failure === MISMATCH &&
  summary.production === 'OFF' && summary.security === 'HOLD' &&
  preflight.markerFreeAdmission?.passed === true && DIGEST.test(preflight.a2gEvidenceSha256 ?? '') &&
  Object.keys(preflight.baseProbes ?? {}).length === 2 && !preflight.dependencies &&
  !preflight.sourceChecks && ROLES.every(role => summary.roles?.[role]?.status === 'NOT_ATTEMPTED') &&
  priorRuntime?.kind === 'node' && priorRuntime.status === 'PASS' && priorRuntime.cleanup === 'REMOVED' &&
  priorRuntime.shutdown?.exit === 0 && priorRuntime.shutdown.oom === false &&
  variant?.id === BUILDER_LOCAL_ID && variant.expectedImageId === BUILDER_LOCAL_ID &&
  variant.platform === 'linux/amd64' && variant.repositoryDigest === A2D_BASES.builder.ref &&
  variant.dockerLookupRef === A2D_BASES.builder.ref,
 'A2I_A2H_SUMMARY_UNVERIFIED');
 must(probe?.kind === 'node' && probe.status === 'FAILED' && probe.cleanup === 'UNKNOWN' &&
  probe.primaryFailure === MISMATCH && probe.cleanupFailure === MISMATCH &&
  isDeepStrictEqual(probe, runtime) && isDeepStrictEqual(probe, result), 'A2I_A2H_BUILDER_STOP_UNVERIFIED');
 must(commands?.length === STAGES.length && STAGES.every((stage, i) => commands[i]?.stage === stage),
  'A2I_A2H_COMMAND_SEQUENCE_UNVERIFIED');
 const [imageInspect, created, ...inspects] = commands;
 const proof = verifyBuilderVariant(imageInspect, BUILDER_LOCAL_ID);
 validateProcessCompletion(created, {limit: LIMIT});
 const id = created.stdout.trim();
 must(DIGEST.test(id) && created.stderr === '' &&
  (probe.containerId == null || probe.containerId === id) &&
  (probe.imageId == null || probe.imageId === BUILDER_LOCAL_ID), 'A2I_A2H_CREATE_UNVERIFIED');
 const [first, last] = inspects.map(receipt => verifyStoppedBuilder(inspectOne(receipt), id, proof));
 must(first.Image === BUILDER_INDEX_DIGEST && last.Image === BUILDER_INDEX_DIGEST &&
  sameStoppedBuilder(first, last), 'A2I_A2H_REPORTED_MISMATCH_UNVERIFIED');
 return {id, last, a2gEvidenceSha256: preflight.a2gEvidenceSha256};
}

function sameStoppedBuilder(first, last) {
 return first.Image === last.Image && first.Platform === last.Platform &&
  isDeepStrictEqual(first.ImageManifestDescriptor, last.ImageManifestDescriptor) &&
  first.State.Status === last.State.Status &&
  first.State.StartedAt === last.State.StartedAt && first.State.FinishedAt === last.State.FinishedAt;
}

export async function readSavedBuilder() {
 const snapshots = Object.create(null);
 const record = privateReader(snapshots);
 const directory = '/root/oldx-stage-a2h-' + ATTEMPT;
 await privateDirectory(directory);
 const expected = STAGES.map((stage, i) => 'command-' + String(i + 12).padStart(4, '0') + '-' + stage + '.json');
 const observed = [];
 let count = 0;
 for await (const entry of await opendir(directory)) {
  must(++count <= 256, 'A2I_A2H_DIRECTORY_BOUND');
  if (entry.name.startsWith('command-') && /builder/i.test(entry.name)) observed.push(entry.name);
 }
 must(isDeepStrictEqual(observed.sort(), expected), 'A2I_A2H_UNEXPECTED_BUILDER_COMMAND');
 const target = verifySavedBuilder({
  marker: await record(A2H_MARKER, 4096),
  resourceMarker: await record(directory + '/base-builder-runtime.marker', 4096),
  summary: await record(directory + '/summary.json'),
  runtime: await record(directory + '/base-builder-runtime.json'),
  result: await record(directory + '/base-builder-result.json'),
  commands: await Promise.all(expected.map(name => record(directory + '/' + name)))
 });
 return {...target, snapshots, digest: recordDigest(snapshots)};
}

export async function inspectRetainedBuilder(call, target) {
 must(typeof target?.id === 'string' && DIGEST.test(target.id), 'A2I_RETAINED_BUILDER_EXACT_ID_REQUIRED');
 const variant = await call(BUILDER_INSPECT_ARGS);
 const proof = verifyBuilderVariant(variant, BUILDER_LOCAL_ID);
 const before = await call(['container', 'inspect', target.id]);
 const state = verifyStoppedBuilder(inspectOne(before), target.id, proof);
 must(sameStoppedBuilder(target.last, state), 'A2I_RETAINED_BUILDER_STATE_DRIFT');
 return {variant, before};
}

function verifyRemovalAck(removed, id) {
 validateProcessCompletion(removed, {limit: LIMIT});
 must(removed.stdout.trim() === id && removed.stderr === '', 'A2I_REMOVAL_ACK_UNVERIFIED');
}

export async function removeRetainedBuilder({call, target, save, claim, recheck, approved}) {
 const metadata = {scope: CLEANUP_SCOPE, id: target.id, approved, a2hEvidenceSha256: target.digest};
 const current = await inspectRetainedBuilder(call, target);
 await save('builder-variant', current.variant, true);
 await save('immediate-before', current.before, true);
 await recheck();
 await claim(metadata);
 const removed = await call(['container', 'rm', target.id]);
 await save('remove', removed, true);
 verifyRemovalAck(removed, target.id);
 const absent = await call(['container', 'inspect', target.id]);
 await save('after-remove', absent, true);
 must(confirmedContainerAbsent(absent, target.id), 'A2I_REMOVAL_ABSENCE_UNVERIFIED');
 await recheck();
 await save('summary', {...metadata, status: 'REMOVED_ABSENCE_CONFIRMED', production: 'OFF', security: 'HOLD'}, true);
}

export async function readBuilderCleanup(approved, expectedDigest) {
 must(DIGEST.test(expectedDigest ?? ''), 'A2I_CLEANUP_EVIDENCE_PIN_REQUIRED');
 const target = await readSavedBuilder();
 await privateDirectory(DIRECTORY);
 const snapshots = Object.create(null);
 const record = privateReader(snapshots);
 const marker = await record(MARKER, 4096);
 const summary = await record(DIRECTORY + '/summary.json', 4096);
 const metadata = {scope: CLEANUP_SCOPE, id: target.id, approved, a2hEvidenceSha256: target.digest};
 must(isDeepStrictEqual(marker, metadata) && isDeepStrictEqual(summary,
  {...metadata, status: 'REMOVED_ABSENCE_CONFIRMED', production: 'OFF', security: 'HOLD'}),
 'A2I_CLEANUP_MARKER_SUMMARY_UNVERIFIED');
 const proof = verifyBuilderVariant(await record(DIRECTORY + '/builder-variant.json'), BUILDER_LOCAL_ID);
 const stopped = verifyStoppedBuilder(inspectOne(await record(DIRECTORY + '/immediate-before.json')), target.id, proof);
 must(sameStoppedBuilder(target.last, stopped), 'A2I_CLEANUP_SAVED_TARGET_DRIFT');
 verifyRemovalAck(await record(DIRECTORY + '/remove.json'), target.id);
 must(confirmedContainerAbsent(await record(DIRECTORY + '/after-remove.json'), target.id),
  'A2I_CLEANUP_SAVED_ABSENCE_UNVERIFIED');
 must(recordDigest(snapshots) === expectedDigest, 'A2I_CLEANUP_EVIDENCE_PIN_MISMATCH');
 return {...target, snapshots: {...target.snapshots, ...snapshots}};
}

export function parseCleanupArgs(args) {
 const review = args.length === 3 && args[0] === '--review-retained-builder';
 const remove = args.length === 6 && args[0] === '--remove-exact-a2h-builder-once' &&
  args[3] === '--approve-one-nonforce-removal' && args[4] === '--approved-a2h-evidence-sha256' && DIGEST.test(args[5]);
 must((review || remove) && args[1] === '--approved-source-sha' && SHA.test(args[2]),
  'A2I_CLEANUP_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');
 return {review, approved: args[2], evidenceSha256: args[5]};
}

async function main(args) {
 const {review, approved, evidenceSha256} = parseCleanupArgs(args);
 if (!review) await requireAbsentMarker(MARKER);
 const identity = await sourceIdentity(approved);
 must(identity.revision === approved, 'A2I_CLEANUP_APPROVED_HEAD_REQUIRED');
 const target = await readSavedBuilder();
 must(review || target.digest === evidenceSha256, 'A2I_A2H_EVIDENCE_PIN_MISMATCH');
 const history = await readA2FHistory();
 const call = args => boundedCommand(identity.docker.path, args, {env: history.dockerEnv, timeout: 30000, limit: LIMIT});
 const info = await localDaemon(call);
 must(info.OSType === 'linux' && ['amd64', 'x86_64'].includes(info.Architecture), 'A2I_CLEANUP_DAEMON_PLATFORM');
 validateDockerPlatformAPI(await call(['version', '--format', '{{json .}}']));
 const recheck = async () => {
  await identity.checkSource();
  await preserveSnapshots({...history.snapshots, ...target.snapshots});
  must(await hashFile(identity.docker.path) === identity.docker.sha256, 'A2I_CLEANUP_DOCKER_BINARY_DRIFT');
 };
 if (review) {
  await inspectRetainedBuilder(call, target);
  await recheck();
  return {status: 'RETAINED_BUILDER_IDENTITY_VERIFIED', a2hEvidenceSha256: target.digest};
 }
 const {privateStore} = await import('./step05-stage-a2c-session.mjs');
 const save = await privateStore(DIRECTORY);
 await removeRetainedBuilder({call, target, save, recheck, approved, claim: value => claimOnce(MARKER, value)});
 const snapshots = Object.create(null);
 const record = privateReader(snapshots);
 await record(MARKER, 4096);
 for (const name of ['builder-variant', 'immediate-before', 'remove', 'after-remove', 'summary']) {
  await record(DIRECTORY + '/' + name + '.json');
 }
 const cleanupEvidenceSha256 = recordDigest(snapshots);
 await readBuilderCleanup(approved, cleanupEvidenceSha256);
 return {status: 'REMOVED_ABSENCE_CONFIRMED', cleanupEvidenceSha256};
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
 try {
  console.log(JSON.stringify({scope: CLEANUP_SCOPE, ...await main(process.argv.slice(2)), production: 'OFF', security: 'HOLD'}));
 } catch (error) {
  console.log(JSON.stringify({scope: CLEANUP_SCOPE, status: 'STOP_NO_RETRY', code: safeCode(error), production: 'OFF', security: 'HOLD'}));
  process.exitCode = 1;
 }
}
