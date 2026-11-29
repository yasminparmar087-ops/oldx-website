# BAJUTO / OLDX Step 05 — ONE consolidated four-role repair before another operational attempt

Date: 2026-11-29 IST. Canonical branch: `security-hardening-review` in `yasminparmar087-ops/oldx-website`. This plan supersedes further ad-hoc H2A* source-only micro-patches and repeated one-shot operational tries. Owner requests **all necessary related repairs together** to minimize wasted time, Codex credits and live failures. This document is a SOURCE-ONLY implementation instruction, **not** owner authorization for new remote or local live execution.

## Actual established baseline and no-repeat barrier

Read `AGENTS.md`, `docs/OLDX_CURRENT_HANDOFF.md`, newest Step05 receipts, `docs/OLDX_STEP05_H2AW_MEDIATOR_EXIT1_MISSING_MODULE_HINT_H2AX_NEXT_2026-11-29.md`, H2AJ source manifests, `deployment/four-role/`, `functions/staging-marketplace/four-role/`, and Issue #17. Preserve owner dirty local working changes, historical evidence/receipts, all consumed one-shot markers, old immutable images, image child digests and approval boundaries.

Owner SHA-verified WSL receipt at H2AW:
- Mediator `docker exec` `OFF_PROBE` returned **137**, but main container **exit 1**; Docker `OOMKilled=False`, `Running=False`.
- Stored redacted logs contain **`cannot find module`**; exact missing specifier NOT YET proven. No raw private log/path/secret may be disclosed. Cleanup `REMOVED`.
- Earlier independent H2AL also had main exit 1 / exec exit137.
- Original four pinned H2AU immutable Linux/AMD64 child manifest proofs reported COMPLETE, HTTP200, saved. Historical Mediator Grype **57 findings / 18 HIGH / 0 Critical**, already scanned and imported; DO NOT rescan *the same image*. Gateway/Backend/Reader new scans+runtimes NOT_RUN.
- H2AW ran past Grype database and four-local-image preflight, but did NOT pass actual Mediator OFF health. Production OFF/NO-GO, Step05 ACTIVE, G2/G4/G8/security/hosted HOLD.

Image immutable source observations: `deployment/four-role/Dockerfile.mediator` uses `/nodejs/bin/node` and `/app/functions/staging-marketplace/four-role/mediator.mjs`; the role entrypoint statically imports `server.mjs` -> `bootstrap.mjs` -> `bindings.mjs` and many shared `.mjs` and npm dependencies. `OLDX_H2AH_ENABLED=false` short-circuits application bootstrap **after** Node ESM static linking, so a missing image module can crash OFF startup. H2AJ's previous closure checking counted **84 ESM** and **87 Docker COPY** inputs, but those static counters are not a proof of actual Node resolution in the immutable image. This is a strong hypothesis, not an established module specifier.

## ONE Codex implementation, all connected repairs together

**Mode:** substantive source-only engineering in a single consolidated work item and commit series. No more H2AX/H2AY/... operational wrappers until root causes are resolved. Codex should make its own local fix/test iterations and return **one complete handoff**; do not repeatedly ask the owner to run new WSL commands for each discovered bug.

### 1. Diagnose once — collect all startup defects, not just the first

- Build an exhaustive dependency/import-resolution inventory for **all four** role entrypoints (Mediator, Gateway, Backend, Reader): every relative ESM import/export/re-export, `import()` with statically recoverable paths, bare npm package import, transitive package export, Node builtin and side-effect import, including startup code reached before default-OFF.
- Compare actual file graph against 4 Dockerfiles, 4 Dockerfile-specific `.dockerignore`, 4 `copy-closure.json`, package.json/locks, npm production dependencies, `node_modules` build stage and current image provenance. Detect missing source files, wrong case/path, mismatched ESM exports/package exports, incompatible npm dependency/optional exclusion, wrong WORKDIR/CMD/ENTRYPOINT and Node24/distroless-specific resolution.
- Do not rely only on raw file counts. Create reusable **negative and positive** coverage that identifies *every* unresolved module/file in **one aggregated report** rather than failing on first missing import.
- If repo static evidence cannot uniquely determine the actual H2AW error, prepare **ONE** small fully offline, root-only read-only classification of the **existing** H2AW sanitized log with strict allowlisted repo-public module/category output; no raw logs, arbitrary paths, env, tokens or tracebacks. This must NOT invoke Docker/Grype/registry/SDK. Do not invent exact missing path. If classification is still insufficient, explicitly label the remaining uncertainty and return ONE bounded next test, not many speculative fixes.

### 2. Fix the WHOLE four-role source and packaging closure

- Make all **proven** necessary minimal fixes across Mediator and other three role startup chains in this same source-only task; update role Dockerfiles, Dockerfile-specific excludes, closure manifests, package locks and provenance as actually required. No silent, unrelated upgrades or security weakening. Preserve deterministic version-pinned Node24 Linux/AMD64 distroless nonroot build and `OLDX_H2AH_ENABLED=false` fail-closed contract.
- Fix any shared logic once rather than four divergent patches. Add automated **module graph + Docker COPY/.dockerignore + package/lock + Node resolution** guard, and ensure all four roles pass. A fixed image must be newly versioned; previous Mediator immutable digest cannot be relabeled as fixed.
- Keep error capture privacy-safe and useful. Separate failures: source/import, container start/main exit, probe exit, timeout, output overflow, health contract, shutdown and cleanup. Never let cleanup mask primary failure or repeat completed scans; never log secrets or raw auth material.
- Inspect and correct dangerous false assumptions in previous H2AV/H2AW attempts (DB schema with `v6.x.y`, 180s status timeout, age/hash/path checks, image ID vs manifest digest, private evidence bounds) only where changed tests demonstrate a defect; do NOT relax the guards merely to get PASS.

### 3. Perform one comprehensive PRE-RELEASE validation matrix before any new owner run

- Run only NEW or change-affected targeted offline tests, **not** the entire historical test/build/scan suite. An already completed test may be rerun ONLY when the changed code makes its prior result invalid; document why.
- Tests must verify the **actual** code/fixture resolution path (not solely mock assumptions). Coverage across ALL roles: entrypoint and static import closure resolves under Node24, exact production package dependencies resolvable, Docker context/COPY/exclude closure, image config (nonroot65532, /app, Node24, OFF), `GET /healthz` **200** with correct role/state OFF, Product POST **503**, bounded payloads, no credentials/fallback leakage, no unwanted network, PID/memory/CPU/read-only isolation, SIGTERM/health and owned-container cleanup. Include failure-path tests for early import/process exit, missing module, bad image ID, Grype DB invalid/expired, missing proof, wrong SHA, and cleanup UNKNOWN.
- If the Codex environment permits a **strictly local, unpushed throwaway image build**, test actual Linux/AMD64 runtime startup **with no registry connection** and an isolated new local candidate tag, and report exact image digest. This is *not* permission to touch the owner's WSL or old images. If unavailable, mark image-runtime testing **NOT VERIFIED** and provide one approved owner-side pre-release candidate build+smoke command; don't claim source-only tests guarantee built-image correctness.
- Important release gate: **do not proceed to new image registry push, Grype scan or final one-shot acceptance while any role's imported modules or OFF startup fail.** No blanket success guarantee; stop once with a consolidated defect list, fix it in the same coding task, then revalidate the affected surface.

### 4. Deliver ONE bounded post-fix owner approval/execution packet (not now)

Produce exactly **one** new scoped future command plus a single clear approval packet when source/tests are ready. Proposed authorized path for later owner decision (do not execute now):
  1. Freeze/hash/check source, all four role contexts, old evidence, unchanged-role digests, Docker+Grype readiness and local resource limits **before consuming any new marker or attempting an irreversible operation**.
  2. For each role with a changed image, execute at most one new versioned private Linux/AMD64 build+push, with new immutable index/child digest, corrected copy closure and fresh per-image provenance, image-specific SBOM/Grype only once; do NOT rebuild/push unchanged roles if their old images pass startup and proofs. The historical old Mediator scan stays preserved for the old digest; it does **not** replace a required new-image scan if Mediator is rebuilt.
  3. Verify each newly changed child digest with a new immutable manifest/config proof; reuse exact previous 4 proofs only for **unchanged** image digests, not for any changed one.
  4. Only after verified OFF health of each real pinned image, perform one bounded conditional final role-runtime acceptance (Mediator, Gateway, Backend, Reader), selective existing/fresh per-image scans, strict cleanup/health/no-network/no-root-readwrite evidence. A failure must record exact role and safe root cause without triggering stale retries.
  5. Hosted private staging/Cloud Run/IAM/VPC/controller/key/secret and Seller→Buyer synthetic e2e remain **distinct explicit future gates**; production remains OFF. Never enable production or change Firebase/IAM/Cloud Run/Billing automatically, and do not infer CVE risk acceptance. Existing developer owner consent to source-only work is not approval for a new paid build/push or hosted changes.

If new built images and operational staging cannot all be safely grouped in one command due to genuine permission boundary or long-run uncertainties, deliver **one consolidated approval packet** and a clearly marked minimum number of stages, with specific reasons. Do not bypass a substantive security check just to limit approvals.

### 5. Handoff and acceptance, in ONE Codex response

- Push to `security-hardening-review` ONLY; no main/prod. Update AGENTS top, current Handoff, new source receipt, Issue #17.
- Include actual branch/verified final commit SHA and a concise matrix by role:
  `SOURCE_IMPORT`, `IMAGE_CONTEXT`, `ACTUAL_IMAGE_STARTUP`, `OFF_HEALTH`, `SCAN_EVIDENCE`, `IMMUTABLE_PROOF`, `CLEANUP`, and `NEXT_OWNER_ACTION`. Clearly distinguish PASS, FAILED, NOT_RUN, SOURCE_ONLY.
- Provide number of **NEW/changed tests passed**, exact code root cause(s) established, source files fixed, any remaining unknowns, and one verified future command/approval packet. No new code/test success should be described as production launch GO.
- If there is no clear root cause from source alone, return the single safe read-only existing-log classifier as part of this **same task**, then conclude on available evidence; don't create multiple fresh H2A named loops.

**Success definition for this engineering task**: all identifiable four-role source/package/import defects addressed *as one coherent change set*, all relevant new offline gates PASS, exact remaining operational checks documented once, old evidence preserved, no unapproved live operations. Step05 itself is not DONE until operational proof and owner release review actually pass.


## Implemented source checkpoint — 29 Nov 2026

The consolidated source task is implemented; see [actual execution receipt and full four-role matrix](OLDX_STEP05_CONSOLIDATED_FOUR_ROLE_SOURCE_RECEIPT_2026-11-29.md). 38 distinct NEW offline cases PASS. Exact old missing module and real candidate-image/runtime/security/hosted acceptance remain unverified; do not restart consumed H2A operations. One candidate-only packet precedes any separately approved digest-specific push/scans/hosted work. Production OFF; security HOLD.
