# Bajuto Step05 A3I owner actual 3-GET PASS — 2026-12-03

**Project:** oldx-staging | **Region:** asia-south1 | **Branch:** security-hardening-review | **Source:** owner root WSL screenshot ~19:57 IST.

## Exact visible actual result

```text
step05-a3i-terminal-condition-remainder-readonly-once.py: OK
A3I_READONLY_ONE_SHOT_MARKER=CONSUMED
A3I_GATEWAY_PRIVATE_OFF_NEW_READ=PASS
A3I_WORKFLOW_EXACT_NAME=NOT_FOUND_OR_NOT_VISIBLE
A3I_GATEWAY_DIRECT_IAM_NONPUBLIC_ETAG=PASS
A3I_ROOT_ONLY_RECEIPT_SAVED=YES
A3I_CLOUD_GETS=3 CLOUD_WRITES=0 IAM_WRITES=0
A3I_RESULT=READONLY_REMAINDER_PASS_PRIVATE_OFF_HEALTH_NOT_YET_RUN
A3I_PRODUCT_OFF_PRODUCTION_OFF
```

This **resolves A3H's erroneous Cloud Run v2 readiness selector** with fresh terminalCondition verification. The new A3I root-only receipt (path `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json`) stores private current Gateway default URI, Gateway service UID, generation/revision, exact new Workflow name, original service-level IAM policy/ETag and whether the exact Mediator SA is already a direct Invoker. **Do not put the private receipt contents/etag/policy/URL in GitHub, chat or screenshots.** This GitHub document stores only the output labels.

**What A3I proves:** current new A2J Gateway immutable private OFF Cloud Run v2 control-plane READY; exact Workflow name returned HTTP404 (absent or not visible under owner view); direct Gateway policy no public members with ETag. All three exact GETs succeeded; no writes and no actual authenticated hosted HTTP call. **404 isn't guarantee create permission/exclusive future availability.**

**NO REPEAT:** A3G, A3H, A3I root markers CONSUMED; never rerun old scripts, reset markers, recreate old services, reenable APIs or rerun prior A3D/A3C/A3B/A2Z/A2J/A2L scans and other frozen tests. Product OFF and Production OFF.

## Next phase already narrowly approved by owner

Original A3E approved exactly **one** temporary Workflow (same project, same region) using existing `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com` workflow service account, calling newly deployed `oldx-c2-gateway-h2ah` at **actual receipt-derived root** `<GATEWAY_DEFAULT_RUN_APP_URI>/healthz` using OIDC audience root; allow **at most one** exact Gateway service-level `roles/run.invoker` addition if missing, one Workflows creation + one execution, and guarded cleanup of temporary resources/addition. No broad project IAM, other 6 Invoker edges, public ingress, secret mounts, production or Product ON. Workflows APIs now ENABLED per actual A3G.

A separate source-reviewed one-shot script must:
- Consume and pin A3I root 0600 receipt, fail on missing/stale Gateway UID/immutable OFF contract.
- Use exact Cloud Run service-local IAM policy with original ETag (conditional CAS) before ANY narrower IAM modification; preserve existing unconditional/conditional bindings; if caller already Invoker, no new grant and no removal on cleanup.
- Ensure target IAM isn't public; don't overwrite an IAM policy changed by others.
- Use exact empty Workflow id and `create` only, one operation; no retries after timeout/uncertain POST, no blind create.
- Deploy minimal one-execution source with OIDC audience Gateway root, `GET /healthz`, verify `state=OFF`, `productReady=false`, role `gateway`, HTTP200.
- Save a journal/receipt **before each write** and after the last known response, and stop on ambiguous outcomes.
- Cleanup only resources actually created in this attempt, preserving other work; no IAM removal if caller binding pre-existed; use fresh policy ETag and compare to guard cleanup; do not delete anything by assumed name alone.
- No replay on partial/unknown outcomes; separate read-only reconciliation if stopped.

Official constraints: Google Workflows same-project internal ingress OIDC: https://docs.cloud.google.com/workflows/docs/calling-run-functions ; Cloud Run IAM policy ETag: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/setIamPolicy .

**As of this owner screenshot:** `A3I_ACTUAL_PASS`, `A3J_HOSTED_PROBE_NOT_RUN`, `STEP05_ACTIVE`, `G2_G4_G8_PROVENANCE_HIGH_CVES_INHERITED_IAM_SECRETS_HOLD`, `PRODUCT_OFF`, `PRODUCTION_OFF`.
