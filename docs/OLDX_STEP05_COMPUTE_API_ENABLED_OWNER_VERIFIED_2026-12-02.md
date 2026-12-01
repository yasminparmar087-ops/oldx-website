# OLDX/Bajuto Step 05 — Compute Engine API enabled and verified (owner screenshot; 2 Dec 2026)

## Exact owner-host evidence

Owner in root `OLDX-Ubuntu-24.04` WSL terminal ran a separate, explicitly approved, bounded project-only enablement for `compute.googleapis.com` in `oldx-staging` after the previous H2AA source's already consumed historical check had found it DISABLED. The terminal screenshot shows:

```text
OWNER_PROJECT=VERIFIED
COMPUTE_API_BEFORE=DISABLED
ENABLE_ATTEMPT=ONE_SHOT
COMPUTE_API_AFTER=ENABLED
RESULT=ENABLED_VERIFIED
```

This is **owner-host screenshot evidence**, not an independent assistant Google API call. One-shot marker: `/root/.oldx-step05-compute-api-enable-once-20261202`, which must be preserved and **never reset or rerun**. The command made no explicit VPC, subnet, VM, external ingress, Cloud Run, IAM binding, KMS or Firebase creation/update. Note that Google may automatically create provider-managed service agents/default Compute service accounts when Compute API is enabled; the screenshot does not independently assess such provider-side changes. Project owner and scoped enabled service were checked. Production remains OFF/NO-GO; security/G2/G4/G8/hosted HOLD.

## Preserve earlier milestones (DO NOT REPEAT)

- **A2J** local immutable four-role OFF build/runtime/health/disabled Product checks and exact cleanup fully PASSED and marker consumed; NO additional Docker replay.
- H2AA already consumed with historical DISABLED result (28 Nov IST); **today's new API enablement supersedes its historical *state*, not its provenance**. Don't rerun H2AA.
- Four NEW H2AH service names individually returned NOT_FOUND_OR_NOT_VISIBLE (2 Dec) under approved owner account; do not repeat these same describes. Separate historical `oldx-c2-h2-private-gateway` private OFF service was already created by H2W; preserve. H2M RSA KMS key + /1 version, H2R signer IAM, H2AG Reader SA/key-only IAM have already been completed; no duplicate creation.
- Before API enablement, `compute networks list` and regional subnet list returned permission denied, with cause ambiguous (API disabled vs permission). Do **not** label this as actual network absence.

## Next narrow *read-only* milestone, not executed yet

One **new post-enablement** VPC and `asia-south1` subnet metadata inventory, covered by previously approved exact read-only network discovery scope, using WSL-native isolated gcloud. No repeat of H2Z/H2AA markers, and no creation/update/list IAM policy/Cloud Run service requests. Read only names/auto-subnets and subnet network reference/Private Google Access, not sensitive CIDRs. Stop on permission error, timeout or unexpected response without retry or broadening. If VPC/subnet already exists, reuse only after confirming design/routing constraints and least-privilege identities. If missing or access still denied, obtain a separate owner approval and precise plan before any new network/IAM creation. Enabling Compute Engine API alone does not prove VPC readiness or Product seller-buyer hosted acceptance.

## Security boundaries

No production enablement, no G2/G4/G8 closure, no hosted Product read/write test, no new service deployment, no API enablement beyond `compute.googleapis.com`, no permission grants. Step05 remains ACTIVE; A2J local PASS retained.
