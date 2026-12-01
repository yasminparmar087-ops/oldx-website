# Step 05 — A2I retained Builder cleanup: pre-marker async module cycle

## Owner observed outcome (1 Dec 2026)

One owner-approved non-force Builder cleanup was invoked at source `d3d1132903893df3ebec72c473bb8b5d0651dc13`, runner `scripts/step05-stage-a2i-cleanup.mjs`. Node printed only `Warning: Detected unsettled top-level await` at the executable's awaited `main(...)` call; no completion JSON was printed. The next owner-host **read-only** inventory proved:
- `/root/.oldx-step05-a2h-builder-cleanup-once-20261201` **ABSENT**
- `/root/oldx-a2h-builder-cleanup-20261201` **ABSENT**
- Five expected receipt files and temporary `.write-*` files **ABSENT**.

The script only calls `privateStore(DIRECTORY)` to create the directory **before** attempting the approved exact container removal. Therefore its normal source path never reached removal. There is **no cleanup PASS evidence** and no fresh Docker absence proof; the exact historical Builder container must remain treated as uncleaned until a new guarded check proves otherwise.

## Source root cause

The old cleanup module's `main` called `await import('./step05-stage-a2c-session.mjs')` at runtime. The imported session module statically imports `step05-stage-a2i-control.mjs`, which statically imports the **currently evaluating** cleanup module. The awaited dynamic import is blocked on completing that same initial evaluation, forming an asynchronous module-evaluation cycle with no pending event-loop work; Node reports unsettled top-level await rather than returning a normal STOP receipt. A minimal isolated Node 22 ESM reproduction exhibited the warning, and replacing the awaited dynamic import with static import completed. This is a source-level reproduction, **not** a rerun of the owner cleanup or Node 24 repository tests.

## Minimal scoped repair

1. In `scripts/step05-stage-a2i-cleanup.mjs`, statically import `privateStore` from `step05-stage-a2c-session.mjs` and remove the awaited dynamic import inside `main`. No deletion, image identity, stop-state, marker, evidence, owner-auth, or production policy is changed.
2. New `scripts/step05-stage-a2i-cleanup-import-regression.test.mjs` verifies the static import/no awaited circular import, approval gate and test-local privateStore behavior. **Not yet executed on owner's pinned Node 24**; arrange focused test only, without Docker, scans, npm installation, cloud or previous suites.
3. Preserve the old pinned source/command, all A2H/A2G/A2F history, private owner evidence digest, and any one-shot markers. Do **not** blindly rerun the old cleanup command. The original authorized invocation ended abnormally, and a changed-source cleanup still needs fresh owner approval after focused tests.

## Recovery boundary

Before any further mutation, reverify that cleanup marker and directory remain absent and re-check the exact retained Builder ID, cached linux/amd64 variant and stopped state. A new source-pinned, one-shot **only the exact historical stopped Builder** cleanup may proceed solely after explicit renewed owner consent. It may produce `REMOVED_ABSENCE_CONFIRMED` only on a full-ID non-force removal acknowledgment and fresh exact-ID absence. A2I execution requires its own **separate** subsequent owner approval and cleanup evidence. Security/G2/G4/G8 and hosted HOLD, Production OFF/NO-GO, Step 05 ACTIVE.
