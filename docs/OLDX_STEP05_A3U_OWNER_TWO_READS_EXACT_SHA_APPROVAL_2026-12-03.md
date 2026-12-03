# Bajuto Step05 — A3U owner exact-hash approval, pending owner execution

**Date:** 2026-12-03 IST. Owner explicitly replied `ha manjuri chhe` to the single exact SHA-specific question authorizing two bounded **read-only** checks, following A3T HTML404 evidence. This consent does not authorize any replay of hosted health, old Workflow, IAM mutation or changes to Cloud Run.

- Repo/branch: `yasminparmar087-ops/oldx-website` / `security-hardening-review`; source verified at immutable commit `abe56883031096c42b307b10ea681389eb77f0e2`.
- Exact A3U source: `scripts/step05-a3u-gateway-two-reads-once.py` SHA256 `5060df07e55726ad233c1bf0e934d43bbdc3d2993fe6a5c03ab289941e707bcd`.
- Exact companion previously fixed source: `scripts/step05-post-a3o-private-off-health-once.py` at immutable commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6` SHA256 `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`.
- A3U verifies companion hash, imports only functions without running its CLI. It uses the owner's existing native SDK, root A3I inventory, new separate A3U one-shot marker and sanitized 0600 journal.
- Authorized operation 1: exactly one Cloud Logging `Entries.List` POST for the previous `oldx-c2-gateway-h2ah` GET `/healthz` revision request logs during `2026-12-03T16:15:00Z`–`16:35:00Z`, max 20 entries, no next page, no retry.
- Authorized operation 2: exactly one current Cloud Run v2 `services.get` for `projects/oldx-staging/locations/asia-south1/services/oldx-c2-gateway-h2ah`, output only safe ingress/URL/identity/revision/image/readiness flags, no sensitive full payload.
- No Workflow or IAM create/execute/delete/set, no public ingress, Product ON or Production, secrets, deploy or previous marker reset. Limited staging API costs possible.
- **At the time of writing this receipt the owner's A3U script has NOT been run; result is UNKNOWN.** If A3U marker consumed or journal exists, do not rerun. If one read fails, the script may still perform the other independent read and return nonzero.

## Owner Desktop working folder

The owner Desktop contains a stale earlier `step05-post-a3o-private-off-health-once.py` with an incompatible SHA, so do not run A3U against it. Create a new, previously nonexistent Desktop folder `bajuto-a3u-readonly-20261203`, download both immutable sources into that folder with exact expected sibling names, hash verify both before invoking A3U once. No overwrite of earlier files. The one user-visible command is given in the current chat. Raw private receipt, token, request URL, full logs, IAM data and journal must never be pasted into ChatGPT or GitHub.

Status: A3U_OWNER_SHA_APPROVED_NOT_YET_EXECUTED; POST_A3O_HEALTH_NOT_PASS_HTTP404_HTML; TEMP_IAM_AND_WORKFLOW_CLEANUP_VERIFIED; STEP05_ACTIVE; PRODUCT_OFF; PRODUCTION_OFF.
