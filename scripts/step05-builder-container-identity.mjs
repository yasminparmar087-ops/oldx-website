import {A2D_BASES} from './step05-stage-a2d-bases.mjs';
import {BUILDER_ALIASES, verifyA2EImage} from './step05-stage-a2e-bases.mjs';
import {must, verifyContainer} from './step05-four-role-candidate-support.mjs';

const ref = A2D_BASES.builder.ref;
export const BUILDER_INDEX_DIGEST = ref.split('@')[1];
export const BUILDER_LOCAL_ID = 'sha256:0e2646ab57e77b7a384a0cb59b6815b182c77e1f9c3ba36bd8435bd9c4e6680e';
export const BUILDER_INSPECT_ARGS = Object.freeze(['image', 'inspect', '--platform', 'linux/amd64', ref]);
const verifiedProofs = new WeakSet();

export function verifyBuilderVariant(result, expectedId) {
 must(expectedId === BUILDER_LOCAL_ID, 'A2I_BUILDER_LOCAL_ID_UNAPPROVED');
 const inspected = verifyA2EImage(result, 'builder', expectedId);
 const [row] = JSON.parse(result.stdout);
 must(row.RepoDigests.every(digest => BUILDER_ALIASES.includes(digest)),
  'A2I_BUILDER_REPODIGEST_UNAPPROVED');
 const proof = Object.freeze({...inspected, descriptor: inspected.descriptor && Object.freeze(inspected.descriptor),
  dockerLookupRef: ref, expectedImageId: expectedId});
 verifiedProofs.add(proof);
 return proof;
}

export function verifyBuilderContainer(state, expected, proof) {
 must(verifiedProofs.has(proof) && expected.role === 'base-builder' && !expected.mount &&
  expected.image === proof.id && expected.dockerLookupRef === ref &&
  typeof expected.id === 'string' && /^[a-f0-9]{64}$/.test(expected.id) &&
  state?.Config?.Image === ref && [proof.id, BUILDER_INDEX_DIGEST].includes(state.Image),
 'A2I_BUILDER_CONTAINER_IMAGE_UNVERIFIED');
 const descriptor = state.ImageManifestDescriptor;
 if (descriptor != null) {
  const selected = proof.descriptor;
  must(/^sha256:[a-f0-9]{64}$/.test(descriptor.digest ?? '') &&
   (descriptor.platform == null ||
    (descriptor.platform.os === 'linux' && descriptor.platform.architecture === 'amd64' &&
     [undefined, '', 'v1'].includes(descriptor.platform.variant))) &&
   (!selected || !/manifest\.v/.test(selected.mediaType) || selected.digest === descriptor.digest),
  'A2I_BUILDER_CONTAINER_VARIANT_CONTRADICTION');
 }
 must([undefined, '', 'linux', 'linux/amd64'].includes(state.Platform), 'A2I_BUILDER_CONTAINER_PLATFORM');
 return verifyContainer(state, {...expected, image: state.Image});
}
