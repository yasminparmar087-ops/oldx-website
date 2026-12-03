# Bajuto Step05 A3J owner actual failed execution, guarded cleanup PASS; A3K strictly read-only failure logs

**Date:** 2026-12-03 ~20:06 IST | **Project:** `oldx-staging` | **Region:** `asia-south1` | **Branch:** `security-hardening-review`.

## Actual owner evidence (root WSL screenshot)

Exact owner output after SHA256-pinned `step05-a3j-single-workflows-private-off-health-once.py` (`fb3666ea4505241ecbf250770e75c63affa438fcc6e886d744185aafeff3f898`):

```text
step05-a3j-single-workflows-private-off-health-once.py: OK
A3J_ONE_SHOT_MARKER=CONSUMED
A3J_FRESH_READONLY_GATEWAY_IAM_NAME_GUARDS=PASS
A3J_TEMP_WORKFLOW_PRIVATE_OIDC_SOURCE_VERIFIED=PASS
A3J_GATEWAY_SCOPED_CALLER_INVOKER_GRANT=PASS
A3J_ONE_EXECUTION_TERMINAL=FAILED
A3J_PRIVATE_GATEWAY_HEALTH=NOT_PASS
A3J_TEMP_CALLER_INVOKER_REMOVED=PASS
A3J_TEMP_WORKFLOW_GUARDED_CLEANUP=PASS
A3J_RESULT=HEALTH_NOT_PASS_BUT_GUARDED_CLEANUP_PASS
A3J_PRODUCT_OFF_PRODUCTION_OFF_NO_PUBLIC_INVOKER
```

**No hosted success claim:** the single Workflows execution was terminal FAILED; no HTTP200 OFF response was proved. **Successful guarded cleanup** of temporary scoped direct Gateway Invoker and temporary Workflow was explicitly printed. A3J's source records the terminal execution state and healthPass=false in private journal; it does **not** preserve the original execution error payload there. The exact failure cause is **UNKNOWN**. Do not guess it was IAM/VPC/HTTP status without new logs.

**A3J consumed one-shot marker; never rerun, reset, recreate Workflow or re-enable APIs.** A3I/A3H/A3G/A3E/A3F and all previous frozen A2J/A3D etc also no repeat. Production/Product OFF and security/provenance/G2/G4/G8 HOLD.

## Why A3K: read existing platform logs, not old deleted Workflow

Google says `gcloud workflows delete` deletes a workflow **and its executions**: https://docs.cloud.google.com/sdk/gcloud/reference/workflows/delete . Thus execution-specific GET after guarded cleanup may no longer work. Google also confirms Workflows automatically generates start/end execution platform logs in Cloud Logging and workflow labels include `workflows.googleapis.com/execution_id`: https://docs.cloud.google.com/workflows/docs/log-workflow ; https://docs.cloud.google.com/logging/docs/api/platform-logs .

A3K source-only new independent script prepared, **not yet owner-run**:
- Download: ChatGPT conversation attachment `step05-a3k-failed-execution-logs-readonly-once.py` (not yet GitHub committed).
- SHA256 **`c5cc63d941e6c8b2ea4aa365f5d40d52f94b260083a7f7c9a9f5ed160901f7a6`**
- Python compilation PASS and **16/16 new isolated offline mock tests PASS**, no old tests rerun; test SHA256 `49613ccdb853ab68c17ed71648cfa8bde62c2edd79eb6a01d999b60127d2ffd7`.
- Requires owner root WSL, existing owner native gcloud, **A3J root 0600 journal in COMPLETE with FAILED execution, workflowDeleted true, iamCallerAdditionReversed true**, and consumed A3J marker. Reads original unique failed execution ID from private journal without printing it. Never asks user to reveal journal, token, IAM policy, log contents.
- Creates new distinct root-only A3K 0600 one-shot marker **before read**, then executes at most **two new read-only `gcloud logging read` queries** (NOT a Cloud workflow execution): (1) exact failed Workflow execution-id label for 2026-12-03 14:15–14:55 UTC; (2) Gateway service GET /healthz Cloud Run request logs in the same narrowly bounded interval.
- Only summarized counts, error categories and HTTP status codes are printed. Full raw log evidence saved **only on owner root** at `/root/.oldx-step05-a3k-failed-execution-logging-readonly-20261203.json`, mode 0600; **never upload or screenshot that file**. No IAM read/write, no workflow create/execution/delete, no Product or Production changes.
- On no matching logs, do not assert absence of a request or cause; log retention/permissions/visibility can affect result. On timeout/permission/error, STOP, keep marker, design a different separately scoped read-only reconciliation, not the old probe.

**Owner Desktop command** after saving new A3K script next to older source:

```bash
printf '%s\n' 'c5cc63d941e6c8b2ea4aa365f5d40d52f94b260083a7f7c9a9f5ed160901f7a6  step05-a3k-failed-execution-logs-readonly-once.py' | sha256sum -c - && python3 -B step05-a3k-failed-execution-logs-readonly-once.py --a3k-one-failed-execution-logging-readonly
```

Only `A3K_RESULT=READONLY_DIAGNOSTIC_CAPTURED_NO_HEALTH_RETRY` is a diagnostics completion; it does **not** pass the private health test, enable Product or clear inherited IAM/CVE/attestation/security hold. If `A3K_STOP` occurs do not rerun or delete marker. Remain `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`.
