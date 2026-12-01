import {lstat, opendir, realpath} from 'node:fs/promises';
import {isDeepStrictEqual} from 'node:util';
import {A2I_MARKER, A2I_SCOPE, preflightCachedWithBuilderCleanup} from './step05-stage-a2i-control.mjs';
import {NODE_ARGS, inspectOne, privateJSON} from './step05-stage-a2f-control.mjs';
import {BASES, requireAbsentMarker, sha, validateNodeProbe} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must, verifyContainer, verifySessionPolicy} from './step05-four-role-candidate-support.mjs';
import {strictJSONObject, validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
import {classifyPlainFailure} from './step05-stage-a2c-evidence.mjs';
import {verifyA2EImage} from './step05-stage-a2e-bases.mjs';
import {verifyBuilderContainer, verifyBuilderVariant} from './step05-builder-container-identity.mjs';
import {pinnedBasePair} from './step05-pinned-base-reference.mjs';
import {ROLES} from './step05-four-role-package-policy.mjs';

export const A2J_SCOPE = 'oldx.stage-a2j.cached-bases.mediator-first.v1';
export const A2J_MARKER = '/root/.oldx-step05-stage-a2j-once-20261202';
const A2I_REVISION = '59b457db1c0c6756e8717b6425dcc06a2c0a88cd';
const SHA256 = /^[a-f0-9]{64}$/;
const LIMIT = 1048576;
const BUILD_LIMIT = 8 * LIMIT;
const ENTRYPOINT_ERROR = "Error: Cannot find module '/app/scripts/step05-four-role-image-import-check.mjs'";
const REUSED_STAGES = ['CREATE', 'LOGS', 'INSPECT', 'REMOVE', 'ABSENT-INSPECT'];

function verifyMarker(marker) {
 must(marker?.scope === A2I_SCOPE && marker.sourceRevision === A2I_REVISION &&
  marker.approvedCodeRevision === A2I_REVISION && /^[a-f0-9]{24}$/.test(marker.attempt ?? ''),
 'A2J_A2I_MARKER_UNVERIFIED');
}

export function verifyA2IBuildStop(marker, summary, buildMarker, buildResult, command) {
 verifyMarker(marker);
 const preflight = summary?.preflight;
 const mediator = summary?.roles?.mediator;
 const phasePassed = value => value?.status === 'PASS' && value.cleanup === 'REMOVED' &&
  value.primaryFailure === null && value.shutdown?.exit === 0 && value.shutdown.oom === false;
 must(summary?.scope === A2I_SCOPE && summary.sourceRevision === A2I_REVISION &&
  summary.approvedCodeRevision === A2I_REVISION && summary.production === 'OFF' &&
  summary.security === 'HOLD' && summary.status === 'STOP_NO_RETRY' &&
  summary.phase === 'MEDIATOR_CANARY' && summary.failure === 'A2C_MEDIATOR_STOP_NO_LATER_BUILDS' &&
  preflight?.markerFreeAdmission?.passed === true && SHA256.test(preflight.a2hBuilderCleanupSha256 ?? '') &&
  ['runtime', 'builder'].every(name => phasePassed(preflight.baseProbes?.[name])) &&
  ['mediator', 'backend'].every(role => preflight.dependencies?.[role]?.exitCode === 0 &&
   preflight.dependencies[role].timedOut === false && preflight.dependencies[role].overflow === false) &&
  ROLES.every(role => phasePassed(preflight.sourceChecks?.[role])) &&
  ROLES.slice(1).every(role => summary.roles?.[role]?.status === 'NOT_ATTEMPTED'),
 'A2J_A2I_SUMMARY_UNVERIFIED');
 must(buildMarker?.scope === A2I_SCOPE && buildMarker.attempt === marker.attempt &&
  mediator?.status === 'FAILED' && mediator.buildExit === 1 && mediator.imageId === null &&
  mediator.runtime?.status === 'NOT_RUN' && mediator.runtime.cleanup === 'NOT_CREATED' &&
  isDeepStrictEqual(mediator, buildResult), 'A2J_A2I_MEDIATOR_RESULT_UNVERIFIED');
 must(command?.stage === 'mediator-BUILD' && command.code === 1 && command.timedOut === false &&
  command.overflow === false && typeof command.stdout === 'string' && typeof command.stderr === 'string' &&
  Buffer.byteLength(command.stdout) + Buffer.byteLength(command.stderr) <= BUILD_LIMIT,
 'A2J_A2I_BUILD_COMMAND_UNVERIFIED');
 const failure = classifyPlainFailure(command, 'mediator');
 const output = command.stdout + '\n' + command.stderr;
 must(isDeepStrictEqual(failure, mediator.failure) && failure.dockerfileLine === 104 &&
  failure.category === 'NODE_ERROR_CODE_OBSERVED' && isDeepStrictEqual(failure.codes, ['MODULE_NOT_FOUND']) &&
  output.split(/\r?\n/).some(line => line.replace(/^#[0-9]+\s+(?:[0-9.]+\s+)?/, '').trim() === ENTRYPOINT_ERROR),
 'A2J_A2I_ENTRYPOINT_ERROR_UNVERIFIED');
}

export function verifyReusableBase(name, marker, savedBase, probe, resourceMarker, runtime, result, commands) {
 verifyMarker(marker);
 must(Object.hasOwn(BASES, name) && resourceMarker?.scope === A2I_SCOPE &&
  resourceMarker.attempt === marker.attempt && probe?.status === 'PASS' && probe.kind === 'node' &&
  probe.cleanup === 'REMOVED' && probe.primaryFailure === null && probe.shutdown?.exit === 0 &&
  probe.shutdown.oom === false && probe.main?.running === false && probe.main.exit === 0 && probe.main.oom === false &&
  isDeepStrictEqual(probe, runtime) && isDeepStrictEqual(probe, result), 'A2J_A2I_PROBE_UNVERIFIED');
 const {containerId: id, imageId: image} = probe;
 const pair = pinnedBasePair(name, image);
 must(typeof id === 'string' && SHA256.test(id) && savedBase?.id === image &&
  savedBase.expectedImageId === image && savedBase.platform === 'linux/amd64' &&
  savedBase.repositoryDigest === pair.dockerLookupRef && savedBase.dockerLookupRef === pair.dockerLookupRef &&
  probe.dockerLookupRef === pair.dockerLookupRef, 'A2J_A2I_BASE_BINDING_UNVERIFIED');
 const role = 'base-' + name;
 const stages = [name + '-BASE-IDENTITY', ...REUSED_STAGES.map(stage => role + '-' + stage)];
 must(commands?.length === stages.length && stages.every((stage, i) => commands[i]?.stage === stage),
  'A2J_A2I_BASE_COMMANDS_UNVERIFIED');
 const [imageInspect, created, logs, stopped, removed, absent] = commands;
 const proof = name === 'builder' ? verifyBuilderVariant(imageInspect, image) : verifyA2EImage(imageInspect, name, image);
 for (const command of [created, logs, removed]) validateProcessCompletion(command, {limit: LIMIT});
 must(created.stdout.trim() === id && removed.stdout.trim() === id && removed.stderr === '' &&
  confirmedContainerAbsent(absent, id), 'A2J_A2I_BASE_CLEANUP_UNVERIFIED');
 const node = validateNodeProbe(strictJSONObject(logs.stdout));
 must(isDeepStrictEqual(node, probe.result), 'A2J_A2I_BASE_NODE_UNVERIFIED');
 const state = inspectOne(stopped);
 const ownership = {id, image, attempt: marker.attempt, role, dockerLookupRef: pair.dockerLookupRef};
 must(state?.Name === '/oldx-a2i-' + role + '-' + marker.attempt, 'A2J_A2I_BASE_NAME_UNVERIFIED');
 if (name === 'builder') verifyBuilderContainer(state, ownership, proof);
 else verifyContainer(state, ownership);
 verifySessionPolicy(state, {scope: A2I_SCOPE, source: A2I_REVISION, nodePath: BASES[name].node, args: NODE_ARGS});
 const s = state.State;
 must(s?.Status === 'exited' && s.Running === false && s.OOMKilled === false &&
  s.Paused === false && s.Restarting === false && s.Dead === false && s.ExitCode === 0,
 'A2J_A2I_BASE_NOT_SAFE_STOPPED');
 return {probe, base: {id: image, node, ...pair}};
}

export async function readA2IEvidence() {
 must(process.getuid?.() === 0 && process.platform === 'linux' &&
  process.env.WSL_DISTRO_NAME === 'OLDX-Ubuntu-24.04', 'A2J_ROOT_WSL_REQUIRED');
 const snapshots = Object.create(null);
 async function read(path, limit = LIMIT) {
  const entry = await privateJSON(path, limit);
  snapshots[path] = entry.sha256;
  return entry.value;
 }
 const marker = await read(A2I_MARKER, 4096);
 verifyMarker(marker);
 const directory = '/root/oldx-stage-a2i-' + marker.attempt;
 const dir = await lstat(directory);
 must(dir.isDirectory() && dir.uid === 0 && !(dir.mode & 0o077) &&
  await realpath(directory) === directory, 'A2J_A2I_EVIDENCE_DIRECTORY_UNVERIFIED');
 const files = [];
 for await (const entry of await opendir(directory)) {
  must(files.length < 512, 'A2J_A2I_EVIDENCE_DIRECTORY_BOUND');
  files.push(entry.name);
 }
 const commandFiles = files.filter(name => /^command-\d{4}-/.test(name)).sort();
 function findCommand(stage, count = 1) {
  const matches = commandFiles.filter(name => name.slice(13) === stage + '.json');
  must(matches.length === count, 'A2J_A2I_COMMAND_FILE_UNVERIFIED');
  return matches.at(-1);
 }
 const build = findCommand('mediator-BUILD');
 must(commandFiles.at(-1) === build &&
  ROLES.slice(1).every(role => !files.includes(role + '-build.marker')), 'A2J_A2I_LATER_WORK_FOUND');
 const local = (name, limit) => read(directory + '/' + name, limit);
 const summary = await local('summary.json');
 verifyA2IBuildStop(marker, summary, await local('mediator-build.marker', 4096),
  await local('mediator-result.json'), await local(build, 6 * BUILD_LIMIT + 4096));
 const baseProbes = {};
 for (const name of ['runtime', 'builder']) {
  const role = 'base-' + name;
  const selected = [findCommand(name + '-BASE-IDENTITY'),
   ...REUSED_STAGES.map(stage => findCommand(role + '-' + stage, stage === 'INSPECT' ? 4 : 1))];
  must(isDeepStrictEqual(selected, [...selected].sort()) && selected.at(-1) < build,
   'A2J_A2I_BASE_COMMAND_ORDER_UNVERIFIED');
  baseProbes[name] = verifyReusableBase(name, marker, summary.preflight.baseAcquisition[name],
   summary.preflight.baseProbes[name], await local(role + '-runtime.marker', 4096),
   await local(role + '-runtime.json'), await local(role + '-result.json'),
   await Promise.all(selected.map(path => local(path))));
 }
 must(baseProbes.runtime.probe.containerId !== baseProbes.builder.probe.containerId,
  'A2J_A2I_DUPLICATE_CONTAINER_ID');
 return {baseProbes, snapshots, cleanupSha256: summary.preflight.a2hBuilderCleanupSha256,
  summarySha256: snapshots[directory + '/summary.json'],
  digest: sha(JSON.stringify(Object.entries(snapshots).sort()))};
}

export async function preflightA2J({approved, root, evidenceSha256}) {
 await requireAbsentMarker(A2J_MARKER);
 must(SHA256.test(evidenceSha256 ?? ''), 'A2J_A2I_EVIDENCE_PIN_REQUIRED');
 const old = await readA2IEvidence();
 must(old.digest === evidenceSha256, 'A2J_A2I_EVIDENCE_PIN_MISMATCH');
 const admission = await preflightCachedWithBuilderCleanup({approved, root, cleanupApproved: A2I_REVISION,
  evidenceSha256: old.cleanupSha256, scope: A2J_SCOPE});
 if (!admission.ready) return admission;
 for (const [name, {base, probe}] of Object.entries(old.baseProbes)) {
  const current = admission.bases[name];
  must(current.id === base.id && current.dockerLookupRef === base.dockerLookupRef &&
   current.platform === 'linux/amd64', 'A2J_CURRENT_BASE_DRIFT');
  const absent = await boundedCommand(admission.docker.path, ['container', 'inspect', probe.containerId], {
   env: admission.history.dockerEnv, timeout: 30000, limit: LIMIT
  });
  must(confirmedContainerAbsent(absent, probe.containerId), 'A2J_CURRENT_BASE_CONTAINER_ABSENCE_UNVERIFIED');
 }
 Object.assign(admission.proofs.snapshots, old.snapshots);
 return {...admission, reusedBaseProbes: old.baseProbes};
}
