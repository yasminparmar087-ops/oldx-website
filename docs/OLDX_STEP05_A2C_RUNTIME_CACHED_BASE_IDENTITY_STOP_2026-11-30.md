# BAJUTO Step05 — Actual A2C cached runtime base inspect FAIL, marker CONSUMED (2026-11-30)

Owner screenshot at approximately 19:40 IST on 30 Nov 2026, **actual** once-approved corrected A2C execution. Owner source approval `5c89b88e2838d0dc2a35642fd87fe097d310ba01`. GitHub docs-only head at the time `d453409de380d796df6f7bc880a6241b917d68ed`; cloned `/root/oldx-stage-a2c-source-beHTeJz0` [suffix as visible; do not rely on transcribed path for a future command]. The runner `scripts/step05-stage-a2c-once.mjs` printed SHA256 OK. No sudo/Windows CMD confusion, Linux Node24 VM experimental warning seen (not failure).

## Owner-visible JSON

```text
scope=oldx.stage-a2c.mediator-first.v1
approvedCodeRevision=5c89b88e2838d0dc2a35642fd87fe097d310ba01
sourceRevision=d453409de380d796df6f7bc880a6241b917d68ed
phase=PINNED_CACHED_BASES
status=STOP_NO_RETRY
production=OFF
security=HOLD
roles.mediator/gateway/backend/reader=NOT_ATTEMPTED
preflight.windowsStorageDiagnostic.exitCode=0
preflight.windowsStorageDiagnostic.complete=true
preflight.windowsStorageDiagnostic.stderrPresent=true; stderrClass=UNCLASSIFIED_STDERR
preflight.storage.backingDrive=D
preflight.storage.physicalFreeBytes=63692005376
preflight.storage.linuxFreeBytes=996487917568
preflight.storage.dockerFreeBytes=996487917568
preflight.baseProbes={}
failure=A2C_RUNTIME_BASE_IDENTITY_EXIT_NONZERO
```

The stdout screenshot contains a local summary SHA256, not independently rehashed by assistant; no need to transcribe unknown private paths/digests. This is **progress**: Windows storage, native Docker daemon context, D: backing and storage validations succeeded, old saved four proofs checked, and session advanced to `PINNED_CACHED_BASES`.

Frozen code inspected at source commit `5c89b88...`, `scripts/step05-stage-a2c-once.mjs` lines 66–70: before a base probe, it performs `docker image inspect <BASES.runtime.ref>` and returns `A2C_RUNTIME_BASE_IDENTITY_EXIT_NONZERO` if Docker exits nonzero. Runtime ref is `gcr.io/distroless/nodejs24-debian13:nonroot@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec` in `scripts/step05-four-role-package-policy.mjs`. Builder reference is `node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`. There was NO successful cached runtime identity validation; no base Node version container, no npm ci, no four source checks, no Mediator or remaining build. Unknown whether image is missing, stored under another reference, digest/tag alias mismatch, or CLI resolution failure. Do not assert the image missing or that changing a base pin fixes it.

**Critical:** the new global A2C marker `/root/.oldx-step05-stage-a2c-once-20261129` was claimed at line 46 BEFORE `PINNED_CACHED_BASES`. The output is `STOP_NO_RETRY`: preserve marker, old receipts, cached Docker images and every historical proof; DO NOT rerun A2C, delete marker, manually retag/pull/prune, or modify production. Old Stage A first failure still UNKNOWN, and none of four corrected Docker image OFF runtimes was verified.

## One new, read-only local cache diagnosis — not a retry

Docker official `image ls --digests` lists images present locally; `image inspect` reads a local image metadata object, not a registry pull. References: https://docs.docker.com/reference/cli/docker/image/ls/ , https://docs.docker.com/reference/cli/docker/image/inspect/ . Recommend ONE owner-run safe bounded inventory in existing `OLDX-Ubuntu-24.04` root:
- use native Linux Docker CLI to list **local-only** repo/digest/IDs, filter to only the two approved public image repos; if candidates found, inspect by local **image ID**, NOT by the failed immutable reference, and check `RepoDigests` exact canonical SHA. Print only booleans/counts and capped code enums (never arbitrary raw logs, other images, private paths or IDs). Read marker as existence only.
- no registry GET, no docker pull/tag/build/run, no npm, no re-check of old private image proofs and no Cloud. If image not available locally or digest absent, **request separately approved anonymous pinned digest pull** (only after verifying digest's correct form, current VHD capacity, provenance and no security regression). If exact digest is present under a valid local name, prepare ONE source-only alias handling correction `image inspect <repo@digest>` instead of `repo:tag@digest` with canonical RepoDigest verification, without compromising SHA policy. Do not assume which outcome now.
- All later builds require distinct newly approved A2D marker namespace, never recycling consumed A2C. Batch root cause fixes and tests in one Codex source-only item with a Mediator-first canary conditional three. No new execution without explicit owner consent.

Step05 ACTIVE, security/G2/G4/G8/hosted HOLD, production OFF/NO-GO. This checkpoint documents observed STOP and read-only next step; not an approval to pull/build/run/scan/push.
