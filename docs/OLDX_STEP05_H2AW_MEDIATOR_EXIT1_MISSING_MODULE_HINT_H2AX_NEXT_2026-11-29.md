# BAJUTO Step05 — H2AW Mediator exit137 / main exit1 with missing-module log hint: H2AX consolidated source decision

Date: 2026-11-29 ~18:42 IST. Owner WSL root screenshot of one hash-verified, READ-ONLY prior H2AW runtime receipt and sanitized log *category* inspection. GitHub branch `security-hardening-review`; prior checkpoint `docs/OLDX_STEP05_H2AW_MEDIATOR_OFF_PROBE_EXIT137_CLEANUP_REMOVED_2026-11-29.md`.

## Actual bounded screenshot result

```text
SUMMARY_VERIFIED=True
FAILED_STAGE=OFF_PROBE
PROBE_EXIT=137
CONTAINER_EXIT=1
CONTAINER_RUNNING=False
CONTAINER_OOM=False
SHUTDOWN_EXIT=1
OOM_EVIDENCE=DOCKER_STATE_FALSE
LOG_CAPTURE_EXIT=0
LOG_TIMEOUT=False
LOG_TRUNCATED=False
LOG_HINT_HEAP_OOM=False
LOG_HINT_FATAL_ERROR=False
LOG_HINT_MISSING_MODULE=True
LOG_HINT_PERMISSION_ERROR=False
LOG_HINT_KILLED_MESSAGE=False
CLEANUP=REMOVED
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

**Interpretation boundaries:** `cannot find module` string exists in captured/sanitized log text of the Mediator container; this is a credible lead to missing Node.js import/entrypoint/package. **Exact module specifier/path and whether the missing module is ESM source in image, npm package, Node runtime or merely secondary text remain UNKNOWN.** `docker exec` died 137 without timeout/overflow, while **the main container exited 1**, OOMKilled false, previous container cleanly removed by H2AW. The `docker exec` SIGKILL could be a consequence of the main process exit rather than its root cause. No evidence of host OOM, cannot categorically exclude it. No reason to increase RAM, relax security, run extra containers or rescan. This is importantly NOT a passed OFF-health contract.

Earlier H2AL owner evidence `docs/OLDX_STEP05_H2AL_ACTUAL_READONLY_EVIDENCE_57_MATCHES_EXIT137_1_2026-11-28.md` reports an older independent Mediator runtime case with docker exec 137 and main exit1. This recurrence supports priority to **image runtime import graph/packaging**, not another generic retry.

## GitHub static source observations (read only)

- Exact `deployment/four-role/Dockerfile.mediator`: Node24 distroless nonroot image, `WORKDIR /app`, `COPY /app/node_modules` from pinned npm-ci builder, explicit `COPY` of ESM closure, `ENTRYPOINT ["/nodejs/bin/node"]`, `CMD ["functions/staging-marketplace/four-role/mediator.mjs"]`. Build/push of 4 *old frozen* images already completed H2AJ; do NOT repeat.
- `functions/staging-marketplace/four-role/mediator.mjs` imports `./server.mjs` then `runFourRole(ROLE)`; `server.mjs` statically imports `../../../scripts/c2-h2-lifecycle-boundary.mjs`, `bootstrap.mjs` and `protocol.mjs`; `bootstrap.mjs` statically imports `./bindings.mjs`. OFF mode short-circuit happens **after** these static imports are resolved. Thus a missing dependency in transitive closure can crash **before** safe OFF HTTP service starts, even when `OLDX_H2AH_ENABLED=false`. Exact missing module still not identified by logs category.
- H2AJ source closure/preflight previously checked 84 ESM source files / 87 Docker COPY statements, but source-only closure verification did not prove runtime resolution inside built image. Actual old immutable child manifest identity was checked 4/4 under H2AU and reused. No new OCI digests exist yet.
- If the missing module resides *inside the image* (entrypoint/transitive file/npm dependency), a source fix alone does not mutate its already-published immutable manifest; any corrected Mediator image would require **separately approved new source build/push, new child digest/manifest proof, fresh image-specific runtime/security evidence**, and updated pinned refs. Other three prior image proofs MAY remain reusable when their exact image identities unchanged, but no blind reuse of old Mediator proof for a new image.
- If the missing-module hint is instead a non-startup/logging artifact, adjust interpretation accordingly and avoid building. No unverified bypass (inject mounted code into read-only container, relaxing nonroot/network/security, changing runtime entrypoint to another image) is allowed.

## ONE FAST H2AX SOURCE-ONLY CODEX TASK — no further diagnostic loop by default

1. Branch `security-hardening-review` only. Read AGENTS, latest Handoff, this note, prior H2AW actual receipt / immutable source, H2AL, H2AJ pinned build source/closure manifests, four role images and Issue #17. No replay of H2AW/H2AV/H2AU/AUTH/OCI GETs/Mediator historic Grype scan. Preserve old markers and private evidence. Do NOT try to read inaccessible Owner private WSL logs from GitHub.
2. Perform full **static Node ESM dependency/import graph and packaging closure audit** starting at Mediator `CMD` and all static transitive imports (including bare package imports, conditional OFF code, module exports and Node24/distro-specific paths) against exact `Dockerfile.mediator`, Dockerfile-specific `.dockerignore`, role `copy-closure.json`, `package-lock.json`, installed package plan and immutable built source provenance. Use static files already in repo; no Docker live. Check whether an actual missing mandatory source file/package/module is provable; report exact path/specifier **ONLY if sourced in public GitHub**. Investigate import failure at startup, do not fix probe timeout blindly.
3. If precise missing import cannot be proven solely from GitHub, create **one** privacy-safe *READ-ONLY offline Owner command* to classify the existing, already-sanitized Mediator `logs.stdout/stderr` without publishing raw logs/paths/secrets. It must verify exact current H2AW parent summary SHA `bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8`, fixed private dir `/root/oldx-h2aw-runtime-selective-20261129T130105Z-27237dcd`, root-only file bounds; emit at most one allowlisted module category and a repo-public specifier if it matches strictly public `/app/features/...|/app/functions/...|/app/scripts/...|node_modules/...|firebase-admin...` path; otherwise emit `REDACTED_UNKNOWN` only. No raw log/traceback. **Avoid inventing source root cause in absence of proof**.
4. If definite source or image packaging fault is found: make *one* minimal additive source-only fix and NEW focused tests; keep current immutable four-image evidence unchanged. Prepare ONE explicit future approval packet for a new Mediator-only versioned build/push with pinned exact new sources and dry-run import closure test, followed by fresh manifest/scan/runtime; do not claim old Mediator proof applies to a newly built image. Other three images/scans remain unattempted and eligible for later separate selective work.
5. If no definite bug: produce ONE source-only decision + one strictly scoped newly approved diagnostic that distinguishes import-path vs missing npm package without re-running old runtime. Do not unconditionally copy image or rerun old H2AW.
6. Push only new source/tests/receipt/Handoff/AGENTS/Issue #17, verified SHA. New focused offline tests only. No current live SDK, Docker, Grype, images, build/push, Cloud, IAM/Firebase/KMS/billing/production. No new H2AX execution approval inferred.

**Project gates:** Step05 ACTIVE; four H2AU manifests actual PASS, old Mediator scan historic57 matches/18HIGH/0Critical, H2AW Mediator runtime FAILED and cleanup REMOVED, Gateway/Backend/Reader scans and runtime NOT_RUN; security/hosted/G2/G4/G8 HOLD, production OFF/NO-GO. Fast workflow should avoid needless further H2A* diagnostic proliferation while preserving nonrepeat guarantees.
