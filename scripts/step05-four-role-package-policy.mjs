// Shared build-time dependency contract; no runtime activation or SDK initialization.
export const ROLES=Object.freeze(['mediator','gateway','backend','reader']);
export const SDK_IMPORTS=Object.freeze({
 mediator:Object.freeze(['firebase-admin/app','firebase-admin/auth']),
 gateway:Object.freeze([]),
 backend:Object.freeze(['firebase-admin/app','firebase-admin/auth','@google-cloud/firestore','@google-cloud/storage','google-auth-library']),
 reader:Object.freeze([])
});
export const RUNTIME_BASE='gcr.io/distroless/nodejs24-debian13:nonroot@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec';
export const BUILDER_BASE='node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54';
export const BUILD_CHECKS=Object.freeze(['scripts/step05-four-role-image-import-check.mjs','scripts/step05-four-role-package-policy.mjs','scripts/step05-four-role-package-tree.mjs','scripts/step05-four-role-build-guard.mjs']);
export const entrypoint=role=>'functions/staging-marketplace/four-role/'+role+'.mjs';
export const packageName=specifier=>specifier.startsWith('@')?specifier.split('/').slice(0,2).join('/'):specifier.split('/')[0];
