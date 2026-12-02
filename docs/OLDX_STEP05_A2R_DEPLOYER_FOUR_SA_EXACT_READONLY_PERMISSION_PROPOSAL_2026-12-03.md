# Bajuto / OLDX — Step05 A2R: exact five-call read-only deployer permissions (SOURCE READY)

> **3 Dec 2026 owner PREMARKER STOP / corrected fast path:** The source blob and 11 tests below document the **initial** A2R proposal, not the latest corrected runner. Owner WSL executed hashes+11 tests PASS, then hit `PINNED_OWNER_PYTHON_MISSING` **before** its A2R one-shot marker and before any A2R IAM API call. The current same-path runner has blob `b2f5e625742a3555d12020da0b146ba8c587270c`; 4 NEW recovery tests blob `f85b080659626adc7789a0ccf545e78819252088` are source ready, not yet owner-run. See [canonical A2R incident and no-repeat correction](OLDX_STEP05_A2R_PREMARKER_PYTHON_STOP_FASTPATH_2026-12-03.md); no bundled-Python reinstall, no A2J/A2L/A2N/A2O/A2P repeats.

**Date:** 3 December 2026 (IST) | **Branch:** `security-hardening-review` | **Production:** OFF / NO-GO

## What was done now (source-only; NO owner-cloud execution)
Following the owner request to continue, source-only A2R replaces broad repeat IAM inventory with a single bounded *proposed* owner-root WSL test for the currently authenticated known owner/deployer identity. The proposal is **not permission to execute remotely**, and the real A2R outputs remain **UNKNOWN** until an independently approved owner run is observed.

* [Default-OFF A2R script](../scripts/step05-a2r-deployer-four-sa-readonly.py): Git blob `b7e135e4d891fc883c06221e7fe96a89491c44e7`, 9,306 bytes.
* [A2R new tests](../scripts/step05-a2r-deployer-four-sa-readonly.test.py): Git blob `a46e399ade1326facc78af62e095782504682548`, 5,005 bytes.
* Local isolated Python syntax compilation and **11/11 new focused OFFLINE mock-only tests PASS**, including exact permission scope, no permission overreach, missing/invalid/duplicate return parsing, no redirect, default OFF, five-test bounded calls, partial permissions HOLD, and marker-before-auth order. GitHub blob hashes independently read back and match the locally tested files. **No tests on owner WSL; no cloud IAM result.** Earlier A2P's 13 tests and A2J/A2L work were **not** reexecuted.

## Frozen exact API scope — five calls only, if separately approved
Owner authenticated principal expected: `yasminparmar087@gmail.com` via the existing native WSL SDK and isolated known CLOUDSDK_CONFIG, project `oldx-staging`. Check the active identity and project strictly before issuing API requests. No impersonation, new login, service account key, or new principal.

| Order | Exact scope | REST method | Asked permissions | Interpretation |
| --- | --- | --- | --- | --- |
| 1 | `cloudresourcemanager.googleapis.com/v1/projects/oldx-staging:testIamPermissions` | POST **read-only test** | `run.services.create`, `run.services.update` | `create`: project-level caller projection. `update`: PROJECT-LEVEL HINT, **not** effective update on any particular existing service |
| 2 | `iam.googleapis.com/v1/projects/-/serviceAccounts/oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com:testIamPermissions` | POST **read-only test** | `iam.serviceAccounts.actAs` | Mediator runtime SA |
| 3 | `iam.googleapis.com/v1/projects/-/serviceAccounts/oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com:testIamPermissions` | POST **read-only test** | `iam.serviceAccounts.actAs` | Gateway runtime SA |
| 4 | `iam.googleapis.com/v1/projects/-/serviceAccounts/oldx-c2-product-backend@oldx-staging.iam.gserviceaccount.com:testIamPermissions` | POST **read-only test** | `iam.serviceAccounts.actAs` | Backend runtime SA |
| 5 | `iam.googleapis.com/v1/projects/-/serviceAccounts/oldx-c2-kms-reader@oldx-staging.iam.gserviceaccount.com:testIamPermissions` | POST **read-only test** | `iam.serviceAccounts.actAs` | Reader runtime SA |

These POST operations call **testIamPermissions**, which tests the caller's rights; they do **not** change IAM policies. This is intentionally not an IAM getIamPolicy sweep, not Cloud Run IAM setIamPolicy, and not Policy Troubleshooter or new service creation.

The restricted script uses one fixed Google API host per request; exact URL+permission allowlist; bounded body (64 KiB), request timeout (30s), no redirect/retry, no raw policy/token/HTTP-error body printing. The frozen identities must not be replaced by historical H2AJ or a different owner. SDK auth token acquisition may refresh an existing local credential cache, but no cloud resource changes are permitted.

## Guardrails and no-repeat
* Default OFF unless exact `--owner-approve-a2r-deployer-four-sa-permissions-readonly-once` flag is supplied after explicit owner scoped approval.
* Owner must run inside existing `OLDX-Ubuntu-24.04` **root** WSL; require existing native SDK + isolated owner config. All three A2N/A2O/A2P prior one-shot markers must exist, root-owned and 0600, never removed. Do not reissue any OCI referrer/Attachments API calls.
* Separate A2R root-only `/root/.oldx-step05-a2r-deployer-four-sa-readonly-once-20261203` is atomically created with fsync **before** authentication/token/first HTTP permission-test. It stays CONSUMED even after an HTTP error, partial result, timeout or failure; **NO AUTO-RETRY, no marker reset, no follow-up GET sweep**.
* Missing returned permission means `NOT_RETURNED` rather than categorical DENIED: API policy limitations and caller context can prevent conclusive effective proof. A returned permission is a positive *caller projection* for that resource at that time, not independent proof of all org deny rules, permission boundaries, live service Invoker access or deployment success.
* Even when all five tests return expected permissions, outcome is `PERMISSION_PROJECTION_RETURNED_WITH_LIMITS` — not hosted PASS, provenance PASS, release GO, G2/G4/G8 GO, or automatic IAM grants.

## Status and next decision
**A2R_SOURCE_READY_VERIFIED_LOCAL_11_OF_11; OWNER_WSL_NOT_EXECUTED; REAL_IAM_PERMISSIONS_UNKNOWN.** Earlier A2J four published current-source images, A2L 18 HIGH/0 Critical current scan evidence, A2N/A2O/A2P consumed metadata, dedicated VPC/PGA and the distinct direct Cloud Run Service Agent role read remain frozen; never repeat them.

**Next request:** Explicitly approve or decline the **single five-call A2R read-only owner-root WSL verification** as scoped above (no login change, IAM grant, Cloud Run deploy, secrets access, Cloud Build, image scan/push or production changes). On approval, issue one Git-blob-hash-verified command that compiles and runs **only the new 11 offline A2R focused tests** before the A2R one-shot remote call, and preserves the marker and partial evidence on any error. Owner terminal screenshots/output are required before recording a real PASS.

Still separate: independently trusted provenance for each A2J digest, vulnerability applicability/risk disposition for the 12 HIGH CVEs, numeric-version runtime/controller secrets, per-destination Invoker edges, private run.app DNS/egress, hosted DEFAULT-OFF testing and bounded synthetic seller/buyer acceptance. **Step05 ACTIVE; G2/G4/G8/security/provenance/hosted HOLD; Production OFF.**

## References
* [A2Q previous source-only matrix](OLDX_STEP05_A2Q_AFTER_A2P_HOSTED_PREDEPLOY_SOURCE_GATE_2026-12-03.md)
* [Four-role manifest source only](../deployment/four-role/manifest.json)
* https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/testIamPermissions
* https://docs.cloud.google.com/resource-manager/reference/rest/v1/projects/testIamPermissions
* https://docs.cloud.google.com/run/docs/reference/iam/permissions
* https://docs.cloud.google.com/run/docs/configuring/services/service-identity
