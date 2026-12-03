# Bajuto Step 05 — post-A3O runner code review BLOCK before owner approval (3 Dec 2026)

## GitHub verified

- Branch `security-hardening-review` HEAD `e061c6076e44c2e519e7c8d87c68358981be9db0`.
- Runner `scripts/step05-post-a3o-private-off-health-once.py` SHA256 `e76a2c9e2d26dabec52c626e942c140826dcb761172c698b9fe3652f4cb13bd8` per Codex screenshot and checked-in receipt.
- Codex reports 9 new auth-focused synthetic tests and compilation PASS; 31 original runner tests were preserved, not rerun.
- Live SDK and Cloud behavior were NOT tested; owner live approval for this exact SHA is not granted.

## Verified spec mismatch — fix before owner approval

New `access_token()` invokes:
```text
.../gcloud --quiet --project=oldx-staging --account=... auth print-access-token --scopes=https://www.googleapis.com/auth/cloud-platform
```
Google's current **GA** `gcloud auth print-access-token` reference (last updated 17 Nov 2026) synopsis lists `ACCOUNT_NAME`, `--lifetime` and the standard gcloud-wide flags; it does **not** list `--scopes`. The `--scopes` flag belongs to a different command family (e.g. `gcloud auth application-default print-access-token`), not established as supported on the GA command:
https://docs.cloud.google.com/sdk/gcloud/reference/auth/print-access-token
https://docs.cloud.google.com/sdk/gcloud/reference/auth/application-default/print-access-token

**Do not execute or grant live owner approval for current SHA yet**. This is an official reference mismatch, not evidence of an observed owner-host failure. The current mocks assert the same `--scopes` argument, so 9/9 mocked PASS does not prove the native gcloud CLI accepts it. A comparable native SDK token was already obtained by A3O on the owner machine using `gcloud auth print-access-token` **without** `--scopes`; A3O's subsequent historical Logging read failed for an unrelated unknown reason.

## One narrow source-only correction

Use LOCAL Codex for one surgical patch:
- Remove unsupported/unverified `--scopes=...` from `gcloud auth print-access-token` invocation. Explicitly explain that account's existing login determines scopes and that no new scope is requested or granted. Do not swap to ADC, service-account impersonation, interactive login or token CLI output. Keep pinned SDK, owner account, `CLOUDSDK_CONFIG`, subprocess without shell, output in memory and suppressed stderr/file logging.
- Update ONLY affected new auth test(s), add a focused test rejecting unexpected token CLI flags, run only changed focused auth tests and Python compilation. No real SDK calls, no Cloud reads/writes, no re-execution of the earlier 31 runner tests (unless direct source change requires it). Preserve other runner safety logic and all prior one-shot markers.
- Save new runner SHA256 and source-only receipt on `security-hardening-review` and Issue #17. Any SHA update invalidates the previous SHA-specific approval packet and requires fresh explicit owner approval for actual one private/OFF hosted health execution.

## Existing safety boundary

Original A3O historical read marker consumed and result READ_UNAVAILABLE_NO_RETRY. Earlier A3J hosted OFF health FAILED with scoped cleanup PASS. Do not replay them, change IAM, create/delete/execute Workflows, alter Cloud Run or secrets, or enable Product/Production. A future owner approval is still scoped to a separately reviewed runner for one private/OFF OIDC `GET /healthz`, exact conditional IAM with expiration when required, at least 8-minute propagation guard, bounded polling and private evidence before guarded cleanup; uncertain operations still STOP with no retries.

**Status:** `POST_A3O_RUNNER_AUTH_FLAG_REVIEW_BLOCK`, `OWNER_EXECUTION_NOT_APPROVED`, `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`.
