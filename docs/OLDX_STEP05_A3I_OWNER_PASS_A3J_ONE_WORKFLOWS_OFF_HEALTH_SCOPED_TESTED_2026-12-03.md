# Bajuto Step 05 — owner A3I PASS; A3J one-shot staged Workflows OIDC private OFF Gateway health

**Date:** 2026-12-03 IST | **Project:** `oldx-staging` | **Region:** `asia-south1` | **Branch:** `security-hardening-review`.

## Owner actual A3I screenshot

The owner root WSL Desktop ran SHA-pinned A3I (SHA256 `1bea45ec0fef44b96b3ee90e86e1bd45b90fc0ab837101a866057d989664ed1f`) and showed exactly:

```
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

A3I succeeded: private OFF service/terminalCondition, unique Workflow name GET 404, service-local IAM no direct public members/ETag, saved root-only receipt. **Do NOT rerun A3I, A3H, A3G, A3E/A3F, or previous A2J/A3D/etc**. No cloud mutation or authenticated hosted HTTP proof yet. Root receipt `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json` holds actual Gateway URI, UID, generation, revision and policy/ETag; **never paste/upload raw receipt or bearer token**.

## Previously approved scope for next one hosted health proof

The original A3E owner approval permits exactly one temporary same-project Workflows -> NEW A2J Gateway `GET /healthz` using OIDC from already existing Mediator SA, at most **one** exact Gateway service-local `roles/run.invoker` addition if needed, one workflow create/execution and identity-guarded cleanup. No public ingress, no Product ON or Production, project-wide IAM, extra APIs, secrets or unrelated Invoker edges. Workflows APIs both verified enabled by owner actual A3G.

Official API/schema reference used:
- Same-project private Cloud Run via Workflows OIDC: https://docs.cloud.google.com/workflows/docs/calling-run-functions
- Workflows YAML HTTP/OIDC: https://docs.cloud.google.com/workflows/docs/http-requests
- Workflows REST create: https://docs.cloud.google.com/workflows/docs/reference/rest/v1/projects.locations.workflows/create
- Executions.create: https://docs.cloud.google.com/workflows/docs/reference/executions/rest/v1/projects.locations.workflows.executions/create
- Cloud Run v2 service IAM setIamPolicy + etag: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/setIamPolicy
- Workflow delete cancels ongoing executions, so clean up **only after observed terminal execution**: https://docs.cloud.google.com/workflows/docs/reference/rest/v1/projects.locations.workflows/delete

## New A3J local offline source and scope — not Cloud executed yet

**Source artifact:** `step05-a3j-single-workflows-private-off-health-once.py`; SHA256 `fb3666ea4505241ecbf250770e75c63affa438fcc6e886d744185aafeff3f898`; 28 NEW focused mock tests and Python compilation PASS, no real Cloud writes. Companion `test_step05_a3j_single_private_health_new.py` SHA256 `d220738518bc0fd6c3044946b878837e23fe6ad07fcdc6470da0628c4dad26e0`. Both are conversation downloadable artifacts; **source file not yet GitHub committed; GitHub stores this hash/receipt/handoff**.

A3J design:
- Requires root `OLDX-Ubuntu-24.04`, pinned unchanged A3I Python file on Desktop, pinned A3I root receipt (uid/mode 0600), new distinct A3J 0600 root one-shot marker and journal, native SDK/owner config. Never reset/retry the A3J marker.
- Three **fresh safety GETs** (do not rerun A3I): exact current Cloud Run Gateway private immutable OFF/UID/revision; exact Gateway policy and ETag compare; exact proposed Workflow name 404. If drift, stop before write.
- **First create only the inert temporary Workflow** (so missing workflow-create/serviceAccountUser permission cannot leave a new Invoker grant); requires source EXACT `http.get` only one URL `<receipt run.app root>/healthz`, OIDC audience exact root, no retry, `timeout: 20`, no Product state change. One Workflows LRO POST and GET-only bounded readiness; verify service account, source and revision.
- Conditionally add only `serviceAccount:oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com` to exact Gateway service-level `roles/run.invoker` with original IAM ETag CAS, verify; if already unconditionally bound, **no IAM write**.
- **Exactly one** executions.create POST; bounded GET-only polling; accept hosted OFF health only if execution SUCCEEDED and result contains HTTP200 with `ok=true`, `role=gateway`, `state=OFF`, `productReady=false`. Failure isn't release approval.
- Only after terminal state: remove only IAM member added by A3J using GET/current ETag and same policy comparison (never remove a pre-existing Invoker); then GET owned exact workflow source+revision and DELETE once; poll deletion operation, require final exact Workflow GET404. On any unknown write/mutation or ongoing execution, STOP and preserve root journal rather than blindly replay or delete.
- All root journal stages are fsynced before each write and after accepted result; actual secrets/policy/URI never printed in summary or committed. A3J is not security/provenance/CVE/production release proof.

**OWNER DESKTOP command** after downloading only A3J Python file next to unchanged A3I script:

```bash
printf '%s\n' 'fb3666ea4505241ecbf250770e75c63affa438fcc6e886d744185aafeff3f898  step05-a3j-single-workflows-private-off-health-once.py' | sha256sum -c - && python3 -B step05-a3j-single-workflows-private-off-health-once.py --a3j-one-private-off-workflows-health-and-guarded-cleanup
```

**Success only if** `A3J_RESULT=ONE_PRIVATE_OFF_HEALTH_PASS_CLEANUP_PASS`. If `A3J_STOP` occurs, do **not rerun**, do not reset/delete markers, do not manually delete resources: preserve private journal `/root/.oldx-step05-a3j-workflows-private-off-health-journal-20261203.json` and plan **new separate read-only reconciliation** from the phase (including possible residual Workflow or scoped IAM addition). Source can stop after partial but recorded writes; do not assume cleanup if not printed.

**Still HOLD:** Step05 ACTIVE; inherited/effective IAM, other 5/6 Invoker edges, image provenance, 18 HIGH matches per A2J image, enabled secret versions/controller, seller-buyer acceptance, G2/G4/G8/security, Product/Production OFF. Workflows hosted OFF proof only tests one route.
