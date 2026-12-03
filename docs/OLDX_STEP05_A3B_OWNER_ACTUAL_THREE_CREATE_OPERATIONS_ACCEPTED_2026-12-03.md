# Bajuto Step05 — A3B owner actual THREE private OFF Cloud Run create Operations ACCEPTED, NOT READY

**Date:** 3 December 2026 IST | project: `oldx-staging` | region: `asia-south1` | branch `security-hardening-review`

## Actual root WSL screenshot
The Owner ran SHA-pinned Desktop `step05-a3b-three-private-off-create-once.py`, SHA-256 `f0ab2e2c17c6acfda167b5fef0aafc70e814082b171b4cc7d4bfd10e9105974a`. Output includes `step05-a3b-three-private-off-create-once.py: OK`, `A3B_PREFLIGHT=PASS THREE_PINNED_A2J_OFF_BODIES=PASS`, then exactly three per-role 0600 one-shot markers `CONSUMED`. Each exact prewrite GET returned `HTTP_404_NOT_FOUND_OR_NOT_VISIBLE`, which is not itself definitive absence. Each one create-only POST returned a Cloud Run long-running Operation and root-only receipt `SAVED=YES`:

| Role | Service name | Exact server-assigned operation | Screenshot result |
|---|---|---|---|
| Gateway | `oldx-c2-gateway-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/59fa0939-e882-4250-a9f1-c2809ccee4fb` | `ACCEPTED_PENDING_NOT_READY` |
| Backend | `oldx-c2-backend-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/14816a7d-ab2a-484c-8cfc-ff5a0dccfe8e` | `ACCEPTED_PENDING_NOT_READY` |
| Reader | `oldx-c2-kms-reader-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/a6dfe94c-c0c2-4129-8fa7-8d9543d4b58f` | `ACCEPTED_PENDING_NOT_READY` |

Concluding exact prints: `A3B_CREATE_POSTS_ACCEPTED=3 CLOUD_IAM_WRITES=0`, `A3B_NO_HOSTED_HTTP_PROOF_NO_INHERITED_IAM_OR_PROVENANCE_WAIVER`, `A3B_PRODUCT=OFF PRODUCTION=OFF`, `A3B_RESULT=THREE_CREATE_OPERATIONS_ACCEPTED_NOT_SERVICE_READY`. **All three creation operations were accepted, but not established as completed successfully or service READY.** Nothing in this screenshot proves effective IAM/hierarchical inheritance, authenticated private HTTP 200, VPC DNS route, Product enabled flow or release safety.

## Never repeat
The three A3B create markers and saved root-only operation receipts have been consumed/written. Never delete/reset or replay A3B, including on pending/error/timeout. No re-creating Mediator A2W, re-running A2X/A2Y/A2Z or old A2J images/builds, A2L scans, A2N/A2O/A2P OCI, A2R/A2U/A2V, old H2AD9 Scheduler. **Do not grant IAM, change ingress, enable Product, use production, or waive 18 HIGH/provenance.** No Cloud mutations by assistant after owner screenshot.

## Next minimal distinct A3C read-only scope
One hash-pinned owner-root-WSL diagnostic should load the exact three A3B root-only receipts and consumed markers, verify image/SA identities from the frozen A3B script hash, and perform at most **three exact Cloud Run v2 Operation GETs**. For each operation `done=true` with no `error`, perform one exact new service GET for immutable image, existing SA, private ingress, OFF env, VPC, scaling and current control-plane revision readiness; only for safe configuration, optionally perform **one exact service-local getIamPolicy GET** (no setIamPolicy) to reject direct public members. Maximum **nine GETs**; no IAM write, hosted HTTP invoke, automatic loops/retries, previous operation/GET repetition or broad inventory. If `pending`, `error`, missing, IAM 403 or config drift: report HOLD; do not automatically recreate or repair. `getIamPolicy` does **not** prove inherited/effective policy.

**Remaining:** Step05 ACTIVE, G2/G4/G8, current A2J images 18 HIGH/12 CVE IDs, independent provenance, nine enabled-secret mounts and independent controller, six Invoker edges, hosted authenticated private network/HTTP, bounded Product acceptance and production GO all HOLD.

Official REST: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations/get ; https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/get ; https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/getIamPolicy
