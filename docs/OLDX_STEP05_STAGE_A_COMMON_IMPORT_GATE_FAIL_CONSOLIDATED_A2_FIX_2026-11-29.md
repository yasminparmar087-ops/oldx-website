# BAJUTO Step05 — Stage A exact four build receipts share BUILD_IMPORT_GATE hints; one consolidated correction

Date: 2026-11-29 ~21:53 IST. Owner supplied SHA-verified read-only WSL evidence after consumed Stage A attempt. Existing Stage A failure checkpoint: `docs/OLDX_STEP05_STAGE_A_FOUR_BUILDS_FAILED_READONLY_CAUSE_PENDING_2026-11-29.md`. Frozen build source SHA `e1df69f822f98b45666628a6c1a13ed3e33a5e21`. Stage A summary SHA `123a70082077ceda4ee37b4c02f2333e7d62dd311b283f6d5f1317d345fb181c` was owner-local matched by the read-only inspector.

## Actual result (screen output, not assistant-local reproduction)

```text
SUMMARY_VERIFIED=True
MEDIATOR_BUILD_EXIT=1; MEDIATOR_TIMEOUT=False; MEDIATOR_OVERFLOW=False
MEDIATOR_ERROR_HINTS=BUILDKIT_GENERIC,BUILD_IMPORT_GATE,BUILD_STEP_FAILED
GATEWAY_BUILD_EXIT=1; GATEWAY_TIMEOUT=False; GATEWAY_OVERFLOW=False
GATEWAY_ERROR_HINTS=BUILDKIT_GENERIC,BUILD_IMPORT_GATE,BUILD_STEP_FAILED
BACKEND_BUILD_EXIT=1; BACKEND_TIMEOUT=False; BACKEND_OVERFLOW=False
BACKEND_ERROR_HINTS=BUILDKIT_GENERIC,BUILD_IMPORT_GATE,BUILD_STEP_FAILED
READER_BUILD_EXIT=1; READER_TIMEOUT=False; READER_OVERFLOW=False
READER_ERROR_HINTS=BUILDKIT_GENERIC,BUILD_IMPORT_GATE,BUILD_STEP_FAILED
COMMON_ERROR_HINTS=BUILDKIT_GENERIC,BUILD_IMPORT_GATE,BUILD_STEP_FAILED
READ_ONLY=COMPLETE_NO_DOCKER_NO_NETWORK_NO_WRITES
```

**Uncertainty:** the regex classifier flags keywords found somewhere in stdout/stderr, NOT the precise first failing Docker instruction or exact Node import exception. BuildKit's `failed to solve` and `did not complete successfully` are generic wrappers. `BUILD_IMPORT_GATE` may be attributable to the import gate invoked in all Dockerfiles, but **has NOT been proven the only root cause**. Do not claim the exact module/import failure or that image runner is fully fixed.

## Frozen static GitHub source facts checked (not a live WSL execution)

- Each of `deployment/four-role/Dockerfile.{mediator,gateway,backend,reader}` in source SHA above has final `USER 65532:65532`, then explicit `RUN --network=none ["/nodejs/bin/node", "scripts/step05-four-role-image-import-check.mjs", "<role>"]` before CMD/ENTRYPOINT. All four invoke the exact shared image check.
- `scripts/step05-four-role-image-import-check.mjs` at same source SHA uses `checkImageImports({role,root=process.cwd()})`, enforces Node24 minor >=12, loads `deployment/four-role/<role>/copy-closure.json`, dynamically `import()`s every ESM closure source and required SDK bare imports, plus calls `auditProductionTree({root})` in `scripts/step05-four-role-package-tree.mjs`. Its CLI prints JSON with `failures`, `dependencyFailures`, `category='IMAGE_IMPORT_CHECK_INVALID'` as appropriate; catches exceptions and returns exit code1. Potential shared issues include distroless Node version mismatch, missing exports/import graph, package tree assumptions, import side-effects and Docker COPY/working directory; NONE yet proven as concrete cause.
- New source-only tests from previous consolidated fix had 38/38 PASS, but the actual candidate `RUN` gate **failed all four**. Source-only fixtures are insufficient proof of in-container behavior; the next engineer must add exact-path failing tests, not weaken the gate.

## OWNER DIRECTION: ONE consolidated resolution with no repeat of old Stage A

1. **One Codex source-only work item on `security-hardening-review`**. Read AGENTS.md, Handoff, previous consolidated source receipt, this checkpoint, four Dockerfiles and exact candidate context creation, actual image-import-check, package policy and package-tree, prior Node24/offline tests. Reuse historical evidence and preserve dirty files.
2. Analyze common BuildKit failure with ONE aggregated result, not one role at a time. Source-only static diagnosis may identify definite bugs; if not, prepare **ONE** bounded offline/local **read-only** classifier over the 4 existing root-private `<role>-BUILD.json` receipts that parses the **structured import-gate JSON results** only (e.g., fixed safe `category` or `failures[*].category`/dependency error codes, installed Node major/minor ranges and final failed stage) and reports only allowlisted codes, NEVER full raw Docker stdout/stderr/logs, arbitrary module paths, credentials, flags or hostnames. No Docker/Grype/rebuild/registry/network execution to collect this existing evidence. This classifier is a final targeted evidence request if otherwise impossible, not a new H2A* diagnostic chain.
3. Fix **all proven shared build/import/packaging errors across all four** in one change set, keeping production OFF, Node24 nonroot, network-none during import check, package hash/copy/lock integrity and strict fail-closed import coverage. Do not remove the import check, silently skip failed packages, add network access, or relax source proof to force PASS. If built-in Node24 minor minimum is incompatible with pinned runtime, correct source/base pin in a coherent justified way, not by bypass.
4. Add only NEW/change-affected offline tests that execute the **actual** shared check against a faithful candidate root/package/lock representation and negative fixtures (missing module, export mismatch, dependency missing, source side effect, Node version mismatch); include all four roles and Dockerfile exact RUN command. If environment supports local unpushed throwaway image build for validation and user's explicit authority allows, do only in a separately scoped approval; **NO live build in this source-only engineering item**.
5. Replace old one-shot with a **new distinct Stage A2 marker and private evidence namespace** and a single pinned verified command. Prepare one explicit future owner approval to run A2 only after source+tests pass; no auto retry of previously consumed A, no changes to old marker/evidence or old Docker images, no registry push, Grype, Firebase, Cloud/IAM, production, CVE acceptance. Don't claim old H2AU manifests prove new images.
6. Push to `security-hardening-review`; update AGENTS, Handoff, receipt, Issue#17; verify final SHA; return a single grouped root-cause table for four roles, NEW tests, exact remaining unknowns, and ONE next execution packet. If no evidence can disambiguate cause, provide only that one read-only structured receipt parser before speculating.

**Observed state:** 4/4 local candidate image builds failed exit1 with no timeout/overflow, no OFF smoke test, candidates NOT_BUILT, no new Grype/SBOM/registry proof/Cloud work. Old historical Mediator scan and previous H2AU 4 manifest proofs are preserved. Step05 ACTIVE, security G2/G4/G8/hosted HOLD, production OFF/NO-GO. This document does not approve any new executable action.


## A2 source checkpoint — 29 Nov 2026

See [actual A2 source receipt](OLDX_STEP05_STAGE_A2_SOURCE_CORRECTION_RECEIPT_2026-11-29.md):35 NEW distinct offline cases have passing evidence, four-role actual Node24 UID65532 checker PASS; old Stage A consumed/all4 builds FAILED. Package-validator and diagnostic defects fixed without base/lock/version changes. Exact common old build cause remains UNKNOWN; A2 builds hard-blocked, ONE next read-only structured4-receipt classification only. Never rerun the historical future Stage A command above or infer image/security PASS. Production OFF; security HOLD.
