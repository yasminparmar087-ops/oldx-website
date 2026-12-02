# Bajuto / OLDX Step05 A2T — faster, bounded private DEFAULT-OFF health proposal (NO DEPLOY)

**Date:** 3 December 2026 (IST) | **Branch:** `security-hardening-review` | **Mode:** SOURCE-ONLY, NOT AUTHORIZED FOR CLOUD EXECUTION | **Production OFF / NO-GO**

## Why this is a genuinely different small step
Previous [A2S map](OLDX_STEP05_A2S_POST_A2R_SECRETS_AND_PRIVATE_ROUTE_SOURCE_DEPENDENCIES_2026-12-03.md) identified **nine missing Secret Manager mounts** and a missing independently witnessed build attestation as blockers for *enabled Product pipeline*. Re-reading the actual existing `functions/staging-marketplace/four-role/bootstrap.mjs` confirms that an explicit `OLDX_H2AH_ENABLED !== 'true'` **returns an OFF runtime before the first mount read or external network call**. Existing `server.mjs` contains `/healthz` 200 with `state:'OFF'` for unbound runtime and a 503 response for non-health routes. These are **source-derived facts**. They open a narrower, possible **private hosted DEFAULT-OFF startup diagnostic** that does not have to pretend that nine uncreated or unknown secrets already exist. This is **not** an enabled feature test or a release waiver.

**Do not apply `deployment/four-role/manifest.json` as it stands**: it still contains `UNKNOWN_*` secret references, unknown image/URI/revision placeholders, and `executionAllowed:false`; Cloud Run would still be asked to resolve those secret mounts. A *future separately owner-approved distinct temporary OFF-only candidate* could omit these volumes and mounts entirely **only for the early-return smoke phase**. All nine mounts remain hard requirements to evaluate before any enabled pipeline.

## New source implementation (not a hosted action)
- [Non-deployable A2T proposal generator](../scripts/step05-a2t-source-only-private-off-smoke-proposal.py): Git blob `5d27c1fe253596c9561ed59d236e3df246f0f04b`, 8,298 characters. Reads tracked manifest, pinned current-source A2J proposal, bootstrap and HTTP server only; rejects public ingress, mutable images, enablement, renamed SAs, missing guard/secret mount expectations; outputs a `schema=oldx.step05.a2t.non-deployable-private-off-smoke-proposal.v1` JSON *design*, explicitly `executionAllowed:false`, `productionAllowed:false`. Not an API resource, not a command to deploy; no `gcloud`, HTTP, Docker, Firebase or secret access.
- [Eleven new A2T source-only focused tests](../scripts/step05-a2t-source-only-private-off-smoke-proposal.test.py): Git blob `5bcce061af4eb4dec63f119912b786dbb862ec6a`, 4,322 characters. **SOURCE PREPARED — Python tests NOT YET EXECUTED**. No claim of 11/11 runtime PASS.
- GitHub connector readbacks after source creation and an independent static cross-check of all four actual source inputs **PASS**: exact source revision `ce36252695a94b06322d087255a8709d953f59b5`, immutable 4 distinct child digests, four matching SAs, 9 deferred mounts, internal ingress, existing VPC/subnet, min=0/max=1, default-OFF env, bootstrap OFF before file reads and server unbound 503. This is **STATIC SOURCE VALIDATION**, not a local runtime test or actual hosted OFF health.

## Proposed single-purpose private OFF gate (future approval required)
For all four exact published current A2J roles in staging, **only after a specific owner security/cost/operational decision**:
1. Project `oldx-staging`, region `asia-south1`; exact A2J Linux/amd64 child digest and existing associated role service-account identity, no alternate H2AJ image, no new Docker build/push or scanner.
2. Cloud Run **ingress internal**, authentication required, **no `allUsers` or `allAuthenticatedUsers`**, with `oldx-c2-staging-private-vpc`, `oldx-c2-staging-asia-south1`, Direct VPC egress `all-traffic`, PGA verified earlier. Min instances 0, max 1, concurrency 1. Keep each service `OLDX_H2AH_ENABLED=false`. Do not grant any service-wide Invoker or mutate older hosted resources by default.
3. **No secret volumes or mounts** in the narrowly scoped OFF-only startup candidate. This works only because present source bails out before reading them. No `latest` secret version, fake Secret Manager references, external config payloads or controller signatures. This **does not** close any enabled secret gate.
4. If explicitly approved and after per-resource prewrite checks, create/read ONLY the named new four-role private candidates (not update/delete older H2W resources), verify image digest/runtime identity/revision/ingress/off env from the actual hosted configuration; then perform strictly authenticated private `GET /healthz` from an authorized route, expect 200 `OFF` and product HTTP 503. No seller/buyer or Firebase synthetic writes.
5. **Cost and risk:** Starting/revising Cloud Run and health requests may incur charges, even if min=0. Each image has A2L 18 HIGH matches (12 CVE IDs), zero reported Critical; no approved current-image HIGH disposition or independently verified current builder provenance. Those remain a **separate explicit staging-only OFF risk assessment**, not a launch acceptance. Zero instances cannot imply zero cost for all provisioning, VPC/IP, logs or invocations. Never auto-issue deploys, IAM grants, service enablement or production traffic based on this proposal.

## What this smaller gate DOES and DOES NOT validate
**Would validate only if actually approved and executed:** hosted immutable image load, default OFF process startup, basic Cloud Run endpoint health and 503 for Product, selected service configuration, some restricted routing if endpoint is reached.

**Would NOT validate:** build provenance, vulnerability clearance, signed `runtime.json`, independent controller custody, Secret Manager numeric mounts/access, KMS sign/read end-to-end, per-target Invoker six-edge access, all `run.app` private DNS/egress, Firestore/Auth/Storage, enabled lifecycle, 2-actor Product acceptance or launch GO. In particular, health 200 in OFF mode does not mean a private downstream API call works.

## Lowest rework sequence
1. **A2T SOURCE PREPARED now.** Use the eleven new offline focused tests only when evaluating this source candidate; **do not rerun** A2R (already owner-consumed), A2J builds/publication, A2K/A2L scans, A2N/A2O/A2P OCI/Attachments, previous VPC creation or Service Agent direct IAM read.
2. Obtain a narrow **new owner decision** for first *staging-only* private OFF hosted candidates, spending/risk disposition and immutable resource naming/prewrite STOP contract. A2R proved caller project-create + four SA actAs **permission projection with limits**, not effective service update/Invoker/denies, so do not claim it grants complete deployment authority.
3. In parallel, keep **enabled-only** secrets (9 mounts), controller trust, verified-builder provenance and applicable 12-CVE release-risk disposition in a separate packet. Do not block offline source preparation on broad Secret Manager inventory when no exact IDs exist.
4. Later owner-authorize private OFF health; only after that source/hosted evidence, separately prepare enabled role-to-role IAM/network, secrets and one bounded synthetic staging lifecycle. Production still needs its own GO.

## Official documentation context (not direct evidence of OLDX cloud state)
- https://docs.cloud.google.com/run/docs/configuring/services/secrets
- https://docs.cloud.google.com/run/docs/securing/ingress
- https://docs.cloud.google.com/run/docs/securing/private-networking
- https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc
- https://docs.cloud.google.com/run/docs/configuring/min-instances

**STATUS:** `A2T_NONDEPLOYABLE_SOURCE_PROPOSAL_PREPARED_STATIC_CHECK_PASS`, `A2T_11_NEW_PYTHON_TESTS_NOT_RUN`, `A2T_CLOUD_REMOTE_NOT_RUN`, `STEP05_ACTIVE`, `G2_G4_G8_SECURITY_PROVENANCE_HOSTED_HOLD`, `PRODUCTION_OFF`.
