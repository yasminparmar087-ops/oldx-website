# BAJUTO Step05 H2AT — owner approves ONE A+B+C scoped run

Date: 2026-11-29 IST. The owner directly replied **"ha manjuri chhe"** to the explicit A+B+C approval request immediately after reviewing source-only H2AT. This is approval for a single bounded workflow, **not** live execution and not blanket approval for arbitrary credential/Cloud changes.

## Source and verification
Canonical [H2AT implementation, evidence and single command](OLDX_STEP05_H2AT_SUPPORTED_AUTH_PROOF_RECOVERY_SOURCE_RECEIPT_2026-11-29.md) at immutable commit `abd0901bfaeda87fa7b18137889c18d5edf5afa3`. At the time of approval branch `security-hardening-review` HEAD was that commit. Verified all **13/13 exact Git blob SHA pins** referenced in the canonical future WSL command using GitHub read-only fetches. Do not modify frozen H2AP/H2AO/H2AQ/H2AR/H2AS source or rerun any consumed past work.

## Exactly approved, in order, without retries

**A — Auth:** One supported existing Owner USER token-cache load/refresh via native gcloud SDK594.0.1, exact prechecked isolated `oldx-staging` configuration; Google OAuth/revalidation network may run and SDK may write the isolated credentials/cache. Maximum one launcher invocation, <=90 seconds; SDK may have internal HTTP retries, so no exact HTTP transaction count is guaranteed. No interactive/browser login or account switch/ADC/service-account impersonation. No secrets to console, argv, environment, logs, repo or files beyond SDK's normal restricted cache.

**B — Proofs:** Only if A and fresh USER-token validation pass, at most one authenticated HTTPS GET each for exactly 4 pre-pinned immutable Artifact Registry child manifests, with bounded bytes/TLS/identity/config/hash/receipt checks. No registry push, tag/pull/build, no repeat or redirect.

**C — Runtime:** Only if ALL four proofs pass, one new scoped OFF-only local run of Mediator plus conditional scan/runtime checks for other three roles. Historical Mediator Grype report is reused, **NEVER rescan**. Existing local image refs and Grype DB only; no external DB update or pulls. Owned-container cleanup evidence and stop-on-failure required.

No Cloud Run/IAM/KMS/Firebase/billing-configuration writes, no paid compute resource provisioning, no production enablement/CVE acceptance. Possible ordinary registry usage charge from metadata GETs. No other activity authorized. Existing old H2AJ/H2AN/H2AM/H2AP/H2AO/H2AQ/H2AR/H2AS markers, receipts, images and hashes remain immutable. No retry if any stage STOP/UNKNOWN, regardless of marker status; preserve evidence.

## Exact owner execution endpoint

The **one source- and Git-blob-verified command in the canonical H2AT receipt** is the approved command, to be run by owner only in the existing WSL root shell; this checkpoint itself does not run it. On completion, inspect bounded H2AT summary and markers read-only, never rerun or reset. Current status remains Step05 ACTIVE, G2/G4/G8/security/hosted HOLD and production OFF/NO-GO until real evidence is reviewed.
