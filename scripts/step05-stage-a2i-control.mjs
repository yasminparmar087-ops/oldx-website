import {preflightCachedWithA2GAbsence} from './step05-stage-a2h-control.mjs';
import {readBuilderCleanup} from './step05-stage-a2i-cleanup.mjs';
import {requireAbsentMarker} from './step05-stage-a2c-preflight.mjs';
import {boundedCommand, confirmedContainerAbsent, must} from './step05-four-role-candidate-support.mjs';
import {BUILDER_LOCAL_ID} from './step05-builder-container-identity.mjs';

export const A2I_SCOPE = 'oldx.stage-a2i.cached-bases.mediator-first.v1';
export const A2I_MARKER = '/root/.oldx-step05-stage-a2i-once-20261201';

export async function preflightA2I({approved, root, evidenceSha256}) {
 await requireAbsentMarker(A2I_MARKER);
 return preflightCachedWithBuilderCleanup({approved, root, cleanupApproved: approved, evidenceSha256, scope: A2I_SCOPE});
}

export async function preflightCachedWithBuilderCleanup({approved, root, cleanupApproved, evidenceSha256, scope}) {
 const cleanup = await readBuilderCleanup(cleanupApproved, evidenceSha256);
 const admission = await preflightCachedWithA2GAbsence({
  approved, root, evidenceSha256: cleanup.a2gEvidenceSha256, scope
 });
 if (!admission.ready) return admission;
 must(admission.bases.builder.id === BUILDER_LOCAL_ID, 'A2I_BUILDER_CACHE_DRIFT');
 const absent = await boundedCommand(admission.docker.path, ['container', 'inspect', cleanup.id], {
  env: admission.history.dockerEnv, timeout: 30000, limit: 1048576
 });
 must(confirmedContainerAbsent(absent, cleanup.id), 'A2I_CURRENT_RETAINED_BUILDER_ABSENCE_UNVERIFIED');
 Object.assign(admission.proofs.snapshots, cleanup.snapshots);
 return admission;
}
