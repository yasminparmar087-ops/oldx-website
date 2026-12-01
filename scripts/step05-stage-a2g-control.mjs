import {preflightA2F} from './step05-stage-a2f-control.mjs';
import {requireAbsentMarker} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must} from './step05-four-role-candidate-support.mjs';
import {verifyA2FCleanup} from './step05-stage-a2g-historical-cleanup.mjs';

export const A2G_SCOPE = 'oldx.stage-a2g.cached-bases.mediator-first.v1';
export const A2G_MARKER = '/root/.oldx-step05-stage-a2g-once-20261201';
const FULL_ID = /^[a-f0-9]{64}$/;
const OUTPUT_LIMIT = 1048576;

export async function requireCurrentA2FAbsence(inspect, id) {
 must(FULL_ID.test(id) && confirmedContainerAbsent(
  await inspect(['container', 'inspect', id]), id), 'A2G_CURRENT_A2F_ABSENCE_UNVERIFIED');
}

export async function preflightA2G({approved, root} = {}) {
 await requireAbsentMarker(A2G_MARKER);
 return preflightCachedWithA2FCleanup({approved, root, scope: A2G_SCOPE});
}

export async function preflightCachedWithA2FCleanup({approved, root, scope}) {
 const admission = await preflightA2F({approved, root, forA2G: true});
 admission.report.scope = scope;
 if (!admission.ready) return admission;
 const cleanup = await verifyA2FCleanup();
 must(cleanup.imageId === admission.bases.runtime.id, 'A2G_ORIGINAL_RUNTIME_ID_DRIFT');
 await requireCurrentA2FAbsence(args => boundedCommand(admission.docker.path, args, {
  env: admission.history.dockerEnv, timeout: 30000, limit: OUTPUT_LIMIT
 }), cleanup.id);
 Object.assign(admission.proofs.snapshots, cleanup.snapshots);
 return admission;
}
