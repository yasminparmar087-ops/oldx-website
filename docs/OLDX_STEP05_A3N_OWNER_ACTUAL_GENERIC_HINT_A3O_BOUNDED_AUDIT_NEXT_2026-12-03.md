# Bajuto Step05 A3N owner actual — generic authorization hint, insufficient evidence; next A3O minimal historical read-only audit

**Date:** 2026-12-03 ~20:43 IST | **Project:** `oldx-staging` | **Region:** `asia-south1` | **Branch:** `security-hardening-review`.

## Owner actual A3N screenshot

Owner root WSL Desktop ran a hash-pinned A3N source from verified commit `1189d86cfaecb8da405f7539c78fdb0983126cb9` alongside pinned A3M; output:

```text
step05-a3m-local-auth-denial-forensics.py: OK
step05-a3n-local-denial-class.py: OK
A3N_ERROR_WORDING_CLASS=GENERIC_AUTHORIZATION_HINT
A3N_ROOT_CAUSE=INSUFFICIENT_EVIDENCE
```

A3N does **not** identify a permission, HTTP status, denied principal, OIDC token acquisition failure, Invoker propagation issue, ingress failure or the cause. Combined with previous A3M, only the ERROR Workflows platform-log entry has a generic authorization-related **string**. The historical A3J execution **FAILED**, but its one temp Gateway Invoker addition and its temp Workflow were guarded-cleaned **PASS**. A3K/A3L/A3M/A3N were local/read-only and did not run a new Cloud health request. No Cloud or IAM writes; Product/Production OFF.

**No repeat:** A3G-H-I-J-K/L/M/N; earlier A2J, A3B/C/D/E/F and old H2AD9. The A3G-J one-shot markers stay consumed; never reset. No rerun of failed Workflow and no speculative permission change. Four A2J Cloud Run roles are private control-plane READY with limits, but authenticated hosted Gateway GET remains unverified.

## Stop iterating local generic-text classifiers

A3K flattened logging payload; A3L, A3M, A3N progressively narrowed source and wording. With A3N returning `GENERIC_AUTHORIZATION_HINT`, **further classification of the same stored strings is not expected to identify a genuine denied permission** absent another independent evidence source. Do not build A3P/A3Q repeated log classifiers.

Next **ONE separate evidence source** can be a bounded *existing* Cloud Audit Logs Data Access query for the **historical A3J** `GenerateIdToken` request. Official documentation confirms `protoPayload.methodName="GenerateIdToken"` belongs to IAM Service Account Credentials Data Access logging: https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds . Coverage/access/retention at that historical time are UNKNOWN. No match never proves token issuance was not attempted. Related Workflow same-project internal Cloud Run OIDC docs: https://docs.cloud.google.com/workflows/docs/authenticate-from-workflow .

## Proposed A3O scope — NOT cloud-approved/executed yet

The A3N committed evidence doc already defines the filter and identified historical outer window `2026-12-03T14:15:00Z` to `2026-12-03T14:55:00Z`. Preserve the pinned A3J caller service account and exact project Workflows service agent, resolve from **source and known project number**, not public guess. Limit to **one** `projects/oldx-staging` Cloud Logging Entries.List read, pageSize=10, no page two, no retries, no widened filter. No raw log entries pasted in chat, committed or sent to Codex. Owner-only runner prints solely allowlisted counts/denied-succeeded-unknown statuses, pagination-present bit and `NO_VISIBLE_MATCH`/unavailable if appropriate. Do not print principal identifiers, emails, tokens, URLs, policy/ETags, full request/response. The actual audit logs may not exist, especially if relevant Data Access logging wasn't enabled at the time.

**Explicit approval boundary:** A3N's owner consent/task was source-only; this fresh historical Cloud Logging read was **deferred pending a separate narrow owner approval**. No Cloud query has been initiated in this follow-up. Prepare the audit-read runner source and new focused mock tests with LOCAL Codex under source-only authority; require owner consent before any actual Google Cloud query. Never enable Data Access logging retroactively or create IAM grants to view it without further approval.

If A3O yields nothing, treat the earlier event as **underdetermined**; avoid serial forensic passes of the same evidence. Consider a **new, separately approved** safe one-off hosted OFF health experiment with appropriate IAM propagation guard only after a concrete plan, cost/permissions/risk and owner scope. This is not currently approved by the A3N result.

**Status:** `A3N_OWNER_ACTUAL_GENERIC_HINT_ROOT_CAUSE_UNKNOWN`, `A3O_READONLY_HISTORICAL_LOG_QUERY_NOT_APPROVED_OR_RUN`, `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`, `G2_G4_G8_SECURITY_PROVENANCE_HIGH_CVE_SECRETS_HOLD`.
