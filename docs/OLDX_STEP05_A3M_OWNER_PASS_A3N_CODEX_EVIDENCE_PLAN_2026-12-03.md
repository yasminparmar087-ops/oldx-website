# Bajuto Step05 — owner A3M local result; A3N focused Codex forensic and read-only evidence plan

**Date:** 2026-12-03 ~20:34 IST | project `oldx-staging` | branch `security-hardening-review` | Product/Production OFF.

## A3M actual owner result

The owner ran SHA-pinned `step05-a3m-local-auth-denial-forensics.py` successfully from root WSL. Screenshot output:

```text
step05-a3m-local-auth-denial-forensics.py: OK
A3M_LOCAL_ONLY=YES
A3M_WORKFLOW_LOG_ENTRIES=2
A3M_GATEWAY_HEALTH_LOG_ENTRIES=0
A3M_A3K_AGGREGATE_REPRODUCED=YES
A3M_A3K_HINT_SEVERITIES=ERROR
A3M_LOG_1_SEVERITY=INFO
A3M_LOG_1_A3K_HINT=NO
A3M_LOG_1_A3K_MATCH_KINDS=NONE_OBSERVED
A3M_LOG_1_A3K_REGEX_ON_A3L_SELECTION=NO
A3M_LOG_1_A3L_DENIAL_SIGNAL=NO
A3M_LOG_1_PERMISSION_MENTIONS=NONE_OBSERVED
A3M_LOG_1_EXPLICIT_HTTP_CODES=NONE_OBSERVED
A3M_LOG_1_EXPLICIT_ERROR_CODES=NONE_OBSERVED
A3M_LOG_2_SEVERITY=ERROR
A3M_LOG_2_A3K_HINT=YES
A3M_LOG_2_A3K_MATCH_KINDS=STRING
A3M_LOG_2_A3K_REGEX_ON_A3L_SELECTION=NO
A3M_LOG_2_A3L_DENIAL_SIGNAL=NO
A3M_LOG_2_PERMISSION_MENTIONS=NONE_OBSERVED
A3M_LOG_2_EXPLICIT_HTTP_CODES=NONE_OBSERVED
A3M_LOG_2_EXPLICIT_ERROR_CODES=NONE_OBSERVED
A3M_DENIAL_EVIDENCE=INSUFFICIENT_EVIDENCE
A3M_ROOT_CAUSE=INSUFFICIENT_EVIDENCE
```

Confirmed: a **STRING** somewhere in the full structured **ERROR** Workflow platform-log payload matches A3K's broad authorization regex but is not reached by A3L selected-key traversal. No exact denied permission, HTTP code, structured error code, origin or root cause is established. Do not claim missing `run.routes.invoke`, IAM propagation, VPC failure or a confirmed 403. No Cloud calls were made in A3M; previous A3J FAILED/guarded cleanup PASS remains. A3G/A3H/A3I/A3J/A3K one-shot markers remain consumed. No repeat.

## One consolidated next action: use LOCAL Codex for A3N SOURCE-ONLY investigation

Goal: efficiently obtain better discriminating evidence **without** another live execution, IAM mutation, Cloud Run redeploy or another repeated one-shot. Distinguish (1) denial while acquiring OIDC ID token, (2) Cloud Run Invoker authorization, (3) ingress refusal, (4) something else/unknown. Treat all as hypotheses. First inspect A3J workflow source actually deployed, service account/OIDC audience and immediate-grant/execute order; separately assess Google Service Account Credentials `GenerateIdToken` Data Access audit logging as a narrow **existing-logs read-only** option, with absence not proof of absence if logging wasn't enabled or records aren't visible. Source-only design first. Official references:
- https://docs.cloud.google.com/workflows/docs/troubleshooting
- https://docs.cloud.google.com/workflows/docs/authentication
- https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds
- https://docs.cloud.google.com/logging/docs/audit/configure-data-access

Privacy: Codex must NOT open/cat/read the private `/root/.oldx-step05-a3k-failed-execution-logging-readonly-20261203.json` or A3J private journal; never give Codex raw logs, tokens, policies, ETags, URI, emails/identifiers. Any new safe local offline analyzer that the owner may separately run must validate root-only 0600 evidence, process it in isolation, and emit only fixed pre-reviewed categories; no snippets, filenames derived from evidence or arbitrary values/keys. Synthetic fixtures only in Codex tests.

**Exact owner Codex task:**
```text
Continue Bajuto Step05 on yasminparmar087-ops/oldx-website branch security-hardening-review ONLY. Verify remote/HEAD first. Read AGENTS.md latest entries, docs/OLDX_CURRENT_HANDOFF.md latest entries, docs/OLDX_STEP05_A3M_LOCAL_FORENSICS_2026-12-03.md, and docs/OLDX_STEP05_A3M_OWNER_PASS_A3N_CODEX_EVIDENCE_PLAN_2026-12-03.md. Owner ran A3M: 2 Workflow platform logs, INFO has no hint, ERROR has authorization regex hit from STRING hidden from A3L selected fields; no explicit HTTP status, permission or structured code. A3M_ROOT_CAUSE=INSUFFICIENT_EVIDENCE. A3J single private hosted request FAILED but scoped IAM/Workflow cleanup PASS. Never rerun A3J, A3K, A3L, A3M, any previous Cloud check, or reset markers.

Do one consolidated A3N SOURCE-ONLY analysis: inspect A3J/A3K/A3L/A3M script sources and actual A3J Workflows YAML creation paths where accessible. Review potential OIDC identity/audience mismatch, immediate Invoker policy propagation, and relevant Cloud Run ingress behavior only as competing hypotheses; explicitly distinguish observations from guesses. Focus on the one missing signal: which *class* of authorization failure appears in the ERROR structured log string; do not attempt to extract raw text or infer specific permission from a broad regex. If justified, implement ONE narrowly scoped LOCAL-only A3N sanitizer with synthetic-only tests that classifies stable vetted error categories without ever printing private raw log data. Provide one hash-pinned command for the OWNER to run privately, not for Codex to run against the actual evidence. Also decide whether an additional limited **read-only** query of existing IAM Credentials GenerateIdToken Data Access audit entries for the exact prior A3J window is genuinely useful; specify exact query, expected limitations, potential missing logs and the smallest necessary one-shot read-only scope; do not execute the query.

Do NOT open/cat/read/upload root A3K log reports or A3J journal, Cloud credentials or IAM policies into Codex; do NOT call gcloud, Cloud APIs or invoke any Workflow; do NOT modify IAM, enable logging/APIs, deploy, enable Product, or touch Production. Do not repeat tests/builds/scans. Run only new focused synthetic tests and Python compilation for any new code. Batch source/doc edits, push only to security-hardening-review and add a brief Issue #17 comment. Report exact SHA256 of new source, test count, commit SHA, conclusion and ONE safe owner command if appropriate. If evidence is insufficient, state it clearly and do not invent a fix.
```

**Next status:** `A3M_OWNER_ACTUAL_PASS_HINT_IN_ERROR_STRING_ROOT_CAUSE_UNKNOWN`, `A3N_SOURCE_ONLY_NOT_YET_EXECUTED`; Step05 ACTIVE, Product/Production OFF; prior G2/G4/G8, inherited IAM, image provenance/CVEs, secret custody and launch HOLD.
