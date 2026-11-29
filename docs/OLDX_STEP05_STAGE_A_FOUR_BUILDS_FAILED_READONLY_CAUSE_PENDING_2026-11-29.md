# BAJUTO Step05 — actual four-role Stage A all BUILD_EXIT_NONZERO; private build-error classification pending

Date: 2026-11-29 ~21:48 IST. Owner WSL screenshot from ONE approved `BAJUTO_STAGE_A` local four-role candidate build+OFF-smoke, originally approved in `docs/OLDX_STEP05_STAGE_A_FOUR_LOCAL_CANDIDATES_OWNER_APPROVED_2026-11-29.md`. Frozen source SHA `e1df69f822f98b45666628a6c1a13ed3e33a5e21`, runner SHA256 `06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61`. Owner clean temporary git clone checked out exact source on local `security-hardening-review` 4 commits behind docs-only remote HEAD; this is intentional and not a failure. `scripts/step05-four-role-candidate-once.mjs: OK` printed. No source integrity error.

## Actual outcome, no guess about root cause

```
outcome=CONSOLIDATED_FAILURES_NO_RETRY
mediator: image=NOT_BUILT, startup=FAILED, cleanup=NOT_CREATED,
   primaryFailure=mediator-BUILD_EXIT_NONZERO
gateway: image=NOT_BUILT, startup=FAILED, cleanup=NOT_CREATED,
   primaryFailure=gateway-BUILD_EXIT_NONZERO
backend: image=NOT_BUILT, startup=FAILED, cleanup=NOT_CREATED,
   primaryFailure=backend-BUILD_EXIT_NONZERO
reader: image=NOT_BUILT, startup=FAILED, cleanup=NOT_CREATED,
   primaryFailure=reader-BUILD_EXIT_NONZERO
summarySha256=123a70082077ceda4ee37b4c02f2333e7d62dd311b283f6d5f1317d345fb181c
security=HOLD; production=OFF
```

The 64-hex summary SHA string was transcribed from owner terminal screenshot and is **NOT independently recomputed by this assistant**. All four roles attempted a `docker build --quiet --pull=false --platform linux/amd64` and returned nonzero before an image was built; hence **NO runtime tests, immutable new OCI image digest, Grype, SBOM, registry push or Cloud staging operation** in this Stage A batch. Failure stage is BUILD, not necessarily an import-level flaw. Four identical outcomes might have one shared root cause but actual reason is UNKNOWN until private build receipts are read. The owner local D: has 60G free / WSL installed on D:; do not infer disk full.

Source static inspection `scripts/step05-four-role-candidate-once.mjs` at the frozen commit: marker exact `/root/oldx-four-role-consolidated-candidates-20261129.marker` created before images; attempt from marker, private directory `/root/oldx-four-role-candidates-<24 hex>`. Runner persists `role-BUILD.json` with `code,timedOut,overflow,stdout,stderr`, but summary prints only `role-BUILD_EXIT_NONZERO`. **The consumed Stage A marker and four error receipts MUST NEVER be deleted, reset, overwritten or replayed.** Preserve old H2AU manifest proofs, older Mediator scan, all candidate contexts and private evidence.

## NEXT — one narrow READ-ONLY four-role root-cause classification

One owner-run WSL root Python `-I -B` read-only inspector should check marker private regular file/root/0600/small and exact scope/source/attempt; private evidence dir root-only, exact `summary.json` SHA above and source/outcome/role state; then each of `mediator-BUILD.json`, `gateway-BUILD.json`, `backend-BUILD.json`, `reader-BUILD.json` root-only regular file bounded to <=4MiB. Print *only* role, bounded integer exit code, timeout/overflow boolean and a fixed allowlist of error classes detected via regex in old private `stderr/stdout` (e.g. DOCKERFILE_SYNTAX, COPY_INPUT_MISSING, PUBLIC_NETWORK_DNS_TLS, NPM_LOCK_INSTALL, NODE_IMPORT_NOT_FOUND, PRODUCTION_IMPORT_GUARD, PERMISSION, DISK_ENOSPC, BUILDKIT_GENERIC), plus optional fixed numerical size/line metadata. Do not echo raw log text, arbitrary paths, error messages, commands, credentials, hosts, image IDs, source contents or private hashes. If any receipt structure mismatches or summary SHA mismatches, STOP. No Docker, Grype, SDK, registry, rebuild or network calls.

When categorized result arrives, give Codex ONE consolidated **source-only** repair task for all four builds (or if environmental issue, one preapproved environment correction), with affected NEW tests once, then one *new* explicitly approved Stage A2 attempt with new marker namespace. No automatic retry of old one-shot A, no blind build retries or speculative repeated diagnostics. Any new successful rebuilt image must get fresh digest-specific proof and image security evidence; old immutable image proof cannot be recycled for changed digests.

Step05 ACTIVE; security/hosted G2/G4/G8 HOLD, production OFF/NO-GO. This checkpoint documents an observed failure, **not** a new execution approval.
