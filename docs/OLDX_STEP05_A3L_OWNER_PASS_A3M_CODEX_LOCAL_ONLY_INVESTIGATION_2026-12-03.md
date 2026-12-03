# Bajuto Step05 A3L owner actual PASS — A3M Codex consolidated local-only investigation

**Date:** 2026-12-03 ~20:19 IST | repo `yasminparmar087-ops/oldx-website` | branch `security-hardening-review` | project `oldx-staging`. Product/Production OFF.

## Owner actual A3L result

Owner root Ubuntu WSL successfully ran SHA-verified `step05-a3l-local-auth-denial-fingerprint.py` (SHA256 `4db12d7127c22780833066059c9388e9d8866294a41ef0d773f4a93d2684a8db`):

```text
step05-a3l-local-auth-denial-fingerprint.py: OK
A3L_LOCAL_ONLY_NO_GOOGLE_CLOUD_CALLS=YES
A3L_A3K_ROOT_ONLY_EVIDENCE=VALID
A3L_WORKFLOW_LOG_ENTRIES=2
A3L_GATEWAY_HEALTH_LOG_ENTRIES=0
A3L_LOG_1_SEVERITY=INFO
A3L_LOG_1_TYPE=WORKFLOW_EXECUTION
A3L_LOG_1_STRUCTURED_PAYLOAD=YES
A3L_LOG_1_ERROR_CODES=NONE_OBSERVED
A3L_LOG_1_HTTP_CODES=NONE_OBSERVED
A3L_LOG_1_EXACT_PERMISSION_NAMES=NONE_OBSERVED
A3L_LOG_1_CATEGORY_SIGNALS=NONE_OBSERVED
A3L_LOG_2_SEVERITY=ERROR
A3L_LOG_2_TYPE=WORKFLOW_EXECUTION
A3L_LOG_2_STRUCTURED_PAYLOAD=YES
A3L_LOG_2_ERROR_CODES=NONE_OBSERVED
A3L_LOG_2_HTTP_CODES=NONE_OBSERVED
A3L_LOG_2_EXACT_PERMISSION_NAMES=NONE_OBSERVED
A3L_LOG_2_CATEGORY_SIGNALS=NONE_OBSERVED
A3L_RESULT=SANITIZED_LOCAL_LOG_FINGERPRINT_COMPLETE_NO_CLOUD_WRITES
A3L_PRODUCT_OFF_PRODUCTION_OFF_A3J_NOT_RETRIED
```

**No exact permission, HTTP code or classified error field was found.** No network call or mutation. A3J still FAILED / health NOT PASS; previous temporary Workflow and temporary Invoker cleanup confirmed. All existing A3G/A3H/A3I/A3J/A3K markers consumed; A3L local-only and completed. Never repeat previous executions/reads or clear markers.

## Why A3K and A3L can disagree

Actual local Python source inspection:
- A3K `classify()` flattens **all** `textPayload`, `jsonPayload`, `protoPayload` for **both entries** to JSON text then regexes for `not.?authorized`, `permission.?denied`, `403`, etc. Its `AUTHORIZATION_DENIED` is therefore a **broad aggregate hint, not a confirmed error specific to the ERROR entry**.
- A3L `selected_strings()` recursively inspects only a fixed subset of keys (`message`, `status`, `error`, etc.), **not arbitrary nested `metadata` or additional structured Workflows platform fields**. It may miss a useful specific signal even if present in a structured payload. The regex differences are another possible source of mismatch.
- Both source observations are factual; the actual raw A3K report content is private and has **not** been exposed to GitHub/the assistant. Do not assert IAM propagation, identity, audience, service ingress, exact denied permission or HTTP403 as cause.
- Official Workflows execution logs can appear as Cloud Logging platform proto payloads: https://docs.cloud.google.com/logging/docs/api/platform-logs ; https://docs.cloud.google.com/workflows/docs/log-workflow. Workflow uses OIDC ID tokens for authenticated Cloud Run calls: https://docs.cloud.google.com/workflows/docs/authenticate-from-workflow.

## One consolidated local Codex task (source-only, no Cloud writes)

Use installed LOCAL Codex for a **single batch** of source review, narrow diagnostics source/test creation, focused testing, GitHub save and handoff. Codex must **NOT read or ingest** the root-only A3K raw log/report or any tokens into its model context, transcript, output or GitHub. It may read the A3J/A3K/A3L **source code** on the owner's Desktop, the GitHub docs and AGENTS instructions.

Suggested exact Codex prompt:

```text
Work on yasminparmar087-ops/oldx-website, branch security-hardening-review ONLY; verify git remote and current HEAD, read AGENTS.md top and newest docs/OLDX_CURRENT_HANDOFF.md plus docs/OLDX_STEP05_A3K_OWNER_AUTHORIZATION_DENIED_LOG_A3L_LOCAL_REDACTED_FINGERPRINT_2026-12-03.md and docs/OLDX_STEP05_A3L_OWNER_PASS_A3M_CODEX_LOCAL_ONLY_INVESTIGATION_2026-12-03.md. Preserve all existing A3G/A3H/A3I/A3J/A3K one-shot markers and previously tested work; no repeated tests, builds or Cloud operations. Product/Production OFF.

Observed owner A3L local-only PASS: 2 Workflows execution system logs (1 INFO, 1 ERROR); both structured; no exact error/permission/HTTP code/category. Earlier A3K flattened all Workflows proto/json payloads and reported only aggregate AUTHORIZATION_DENIED; A3J single hosted health FAILED but scoped IAM/Workflow cleanup passed. Exact cause UNKNOWN. Review source scripts step05-a3j-single-workflows-private-off-health-once.py, step05-a3k-failed-execution-logs-readonly-once.py and step05-a3l-local-auth-denial-fingerprint.py from Windows Desktop if accessible; never execute them.

Design and implement ONE new A3M safe local-only forensic extractor with focused new tests. It must validate the existing A3K root-only JSON file securely (root UID, mode 0600, size, schema, project, no mutations). Crucially, compare A3K's whole-log regex with A3L's limited selected_strings(): inspect Workflows protoPayload/jsonPayload nested fields and log severity separately, but NEVER print, upload, log, or include raw log content, arbitrary values/keys, email addresses, URLs, tokens, IAM policies/Etags, execution IDs or personal data in Codex context, Git, stdout or ChatGPT. Treat raw report /root/.oldx-step05-a3k-failed-execution-logging-readonly-20261203.json as inaccessible to Codex: DO NOT open/cat/read it or run the extractor against it from Codex. Use only synthetic fixtures in local tests. Emit only hardcoded allowlisted diagnostic labels, safe numeric HTTP statuses, known standard error codes or permission-name whitelist, whether A3K's aggregate AUTHORIZATION_DENIED derives from INFO vs ERROR, and a conclusive/insufficient-evidence label. Fail closed and do not guess a root cause.

Run Python compilation and ONLY new focused mock tests; no full CI/build/security rescan. Save only safe source/test/documentation (never real logs) to security-hardening-review branch and add a succinct Issue #17 handoff, if authorized GitHub write access is available. Provide exact source SHA256, new test results, commit SHA, and one copy-paste root-WSL command for the owner to execute the new source after review. Do NOT run gcloud, enable APIs, modify IAM, create/delete/execute workflows, deploy Cloud Run, alter secrets, clear root markers or change Product/Production. If reason stays unknown, recommend next smallest separately scoped READ-ONLY diagnostic, not a new test or guessed fix.
```

**Safety note:** Codex can process local file content through its coding workflow; root/private evidence must be processed **only** by a separate bounded local sanitizer the owner runs, whose emitted summary is safe to share. Any raw report content is out of scope for Codex/GitHub.

## Current checkpoint
`A3L_LOCAL_FINGERPRINT_PASS_NO_EXACT_DENIAL`; `A3M_CODEX_SOURCE_ONLY_NEXT`; `A3J_FAILED_CLEANUP_PASS`; `STEP05_ACTIVE`; `PRODUCT_OFF_PRODUCTION_OFF`; G2/G4/G8, inherited effective IAM, provenance, HIGH image CVEs, secret custody and security/launch HOLD.
