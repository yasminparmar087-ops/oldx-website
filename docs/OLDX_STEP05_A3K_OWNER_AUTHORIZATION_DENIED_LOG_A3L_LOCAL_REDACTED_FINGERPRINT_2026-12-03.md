# Bajuto Step05 — A3K owner actual log evidence; A3L local-only sanitized forensic continuation

**Date:** 2026-12-03 ~20:12 IST | **Repo:** `yasminparmar087-ops/oldx-website` | **Branch:** `security-hardening-review` | **Project:** `oldx-staging` | **Product and Production:** OFF.

## Actual A3K owner result (root WSL screenshot; no Cloud mutation)

```text
step05-a3k-failed-execution-logs-readonly-once.py: OK
A3K_READONLY_ONE_SHOT_MARKER=CONSUMED
A3K_A3J_TERMINAL_FAILED_AND_GUARDED_CLEANUP_VERIFIED_FROM_ROOT_JOURNAL=PASS
A3K_WORKFLOW_EXECUTION_SYSTEM_LOG_ENTRIES=2
A3K_WORKFLOW_ERROR_SEVERITY_ENTRIES=1
A3K_FAILURE_HINTS=AUTHORIZATION_DENIED
A3K_GATEWAY_HEALTH_REQUEST_ENTRIES=0
A3K_GATEWAY_HEALTH_HTTP_STATUS_CODES=NONE_OBSERVED
A3K_ROOT_ONLY_LOG_EVIDENCE_SAVED=YES
A3K_RESULT=READONLY_DIAGNOSTIC_CAPTURED_NO_HEALTH_RETRY
A3K_CLOUD_WRITES=0 IAM_WRITES=0 PRODUCT_OFF PRODUCTION_OFF
```

**Confirmed:** A3J's single Workflow execution FAILED, and its temporary scoped Invoker grant + Workflow were cleaned up (also verified independently from A3J root journal by A3K); A3K found one error-severity Workflow system log and classified its message as `AUTHORIZATION_DENIED`. It found no matching Gateway `GET /healthz` request logs *under the exact filter/window used*, NOT proof the request never reached Cloud Run. **The actual denied permission, principal and point of denial are still UNKNOWN**. Do not infer or patch blindly.

## Source-only diagnostic hypothesis (not established cause)

Audit of original SHA-pinned A3J Python source `fb3666ea4505241ecbf250770e75c63affa438fcc6e886d744185aafeff3f898` shows: Cloud Run service-level `roles/run.invoker` setIamPolicy + verification GET, then **immediate** Workflow Executions.create POST. No propagation wait. Official Google IAM notes policy access changes typically take approximately 2 minutes and can take 7 minutes or longer to propagate. Hence **recent grant propagation** is plausible; other possibilities include OIDC identity/audience, effective/inherited IAM, ingress, authorization or different service-account permissions. Need exact diagnostic evidence before choosing any change. Sources:
- https://docs.cloud.google.com/iam/docs/access-change-propagation
- https://docs.cloud.google.com/workflows/docs/authenticate-from-workflow
- https://docs.cloud.google.com/run/docs/troubleshooting

## New A3L strictly local, sanitized fingerprint — no Cloud request

A3K already captured full raw logs in the owner's **root-only** `/root/.oldx-step05-a3k-failed-execution-logging-readonly-20261203.json`. Do **not** upload, paste or open it for a screenshot; it could contain private headers/URLs/identifiers.

New A3L script `step05-a3l-local-auth-denial-fingerprint.py` generated as conversation download, **SHA256 `4db12d7127c22780833066059c9388e9d8866294a41ef0d773f4a93d2684a8db`**; new isolated tests **18/18 PASS**, Python compilation PASS. Companion local tests SHA256 `01e5f00c09fb88593670454bf7b2d23bdc3fba0c53a186c542fe9c9f581e3a94`. A3L uses **no subprocess, network API or Cloud SDK**, only root-owned 0600 read access to existing A3K report. It validates its schema/project/no-writes and prints allowlisted indicators only: severity, log type, standard error code name, HTTP code tokens, exact **allowlisted** permission names (e.g. `run.routes.invoke`, `iam.serviceAccounts.getOpenIdToken`), categorised indicators for OIDC/audience, ingress, service account, Workflow HTTP step, etc. It never prints raw messages, URLs, emails, workflow execution identifiers, IAM ETag/policies or tokens. It does not overwrite, replay, enable, authorize, retry or clean up any Cloud resources. It does not need a new one-shot Cloud marker because it does **zero Cloud requests**.

On owner's root WSL Desktop after placing the new attached file there:

```bash
printf '%s\n' '4db12d7127c22780833066059c9388e9d8866294a41ef0d773f4a93d2684a8db  step05-a3l-local-auth-denial-fingerprint.py' | sha256sum -c - && python3 -B step05-a3l-local-auth-denial-fingerprint.py --a3l-local-evidence-fingerprint-only
```

Successful local-only label: `A3L_RESULT=SANITIZED_LOCAL_LOG_FINGERPRINT_COMPLETE_NO_CLOUD_WRITES`. If all exact permission/code categories are `NONE_OBSERVED`, do **not** claim an exact denial source; next prepare a separate **minimum read-only** IAM/troubleshooter assessment from documented evidence. **No new Workflow execution, public ingress, IAM write or Product activation is justified by the broad A3K hint alone.**

## No-repeat and release boundaries

Do not rerun A3K/A3J/A3I/A3H/A3G/A3E/A3F, older A2J/A3B/C/D etc, nor repeat the H2AD9 Scheduler probe. Existing private OFF service and cleanup proofs remain. G2/G4/G8/security, 18 HIGH A2J image findings, provenance, inherited IAM, other role edges, nine enabled secrets, synthetic acceptance and Production remain HOLD. Step05 ACTIVE.
