# BAJUTO Step05 — A2F owner STOP in marker-free preflight: generic subprocess exit; don't rerun (2026-11-30)

Owner actual WSL screenshot ~23:47 IST, executing owner-approved Packet2 for source `cde0e7d44507fbf44bc75ba054c7236e35289c95`. The GitHub clone/ancestry/code-diff and pinned LF script SHA256 `bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5` printed OK. At the end the **ONLY** final JSON was:
```json
{"scope":"oldx.stage-a2f.cached-bases.mediator-first.v1","status":"STOP","code":"A2C_SUBPROCESS_EXIT_NOT_ZERO","production":"OFF","security":"HOLD"}
```

Do **not** claim which exact subprocess failed yet. No private receipt for failed preflight was surfaced. **No new A2F role build/runtime PASS**.

## Exact code boundary independently reopened

At source SHA `cde0e7d...`, `scripts/step05-stage-a2f-once.mjs` `main` EXECUTE calls `runApprovedWorkflow(approved,'A2F')`. In `scripts/step05-stage-a2c-once.mjs` line32 `runApprovedWorkflow` awaits `preflightA2F` *before* its own marker claim line55 and its protected post-claim try/catch line58. A failure thrown within this preflight surfaces via the top-level A2F runner catch as exactly `status:'STOP',code:'A2C_SUBPROCESS_EXIT_NOT_ZERO'`, NOT as a `STOP_NO_RETRY` summary. So **this observed exit occurred before this A2F execution claimed its own new marker or created a candidate**, although user may still verify marker absence separately. Do NOT blindly rerun; prevent misleading one-shot success claims.

The generic code comes from `validateProcessCompletion(result)` requiring `result.code===0`. Preflight may call it for:
- read-only `git` inside `sourceIdentity` (branch/status/remote/sha/ancestry/diff);
- read-only Docker `context inspect`, `info --format '{{json .}}'`, `version --format '{{json .}}'`;
- read-only Windows PowerShell D: storage;
- read-only Docker `image inspect --platform linux/amd64` for saved runtime+builder IDs;
- `docker container inspect` of the **already-removed** exact A2E old ID if `confirmedContainerAbsent` does not recognize its nonzero/missing-format response; or absence receipt validation (saved removal subprocess exit0 already owner-reported).

This checkpoint does NOT speculate which stage. Source `confirmedContainerAbsent()` at `scripts/step05-four-role-candidate-support.mjs` requires exit1/no timeout or overflow/empty stdout and one of only THREE exact stderr prefixes with the approved target ID. If current daemon returns another legitimate absence message, the preflight falls through to `inspectOne()`, then `validateProcessCompletion()` throws precisely this generic code. **Possible, NOT proven**; the prior cleanup's identical absent-proof guard successfully accepted its immediate-after-remove inspect, so check actual new response before changing code. Other subprocess failure causes remain possible.

The user-visible Packet1 cleanup screenshot had `REMOVED_ABSENCE_CONFIRMED` for exact full ID `98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275`. Distinct private cleanup marker and receipt remain the basis. Preserve all consumed A2C/A2D/A2E and cleanup markers, both pinned cached bases, old scans and historical immutable proofs. A2F in this particular outcome is not shown to have consumed its marker.

## ONE next read-only diagnostic, do NOT re-run same opaque preflight

Use one **stage-specific** root-WSL Node diagnostic based on the existing clean SHA-pinned checkout. Requirements:
- no Git clone/reset, Docker run/stop/rm/pull/build, npm, registry/Cloud calls, WSL config change, evidence writes or marker operations; do NOT execute original A2F entrypoint.
- source selection: select most recent existing root-only `/root/oldx-a2f-approved-source-*` clone; fail if missing or unsafe; verify runner SHA256 and approved source via original sourceIdentity, load frozen library functions read-only.
- check new A2F marker absent, old A2E evidence and cleanup receipt (private read, no raw content printed).
- call only the already-defined **passive subprocesses once** with exact verified `readOnlyDocker` saved anonymous config: Git sourceIdentity (if failure, classify this stage), Docker context, daemon info, version, PowerShell storage, two exact local image-ID inspections and exact removed-container absence response; no raw stdout/stderr output. For each record stage, PASS or safe code; for removed-container inspect report exitCode, timedOut/overflow, stdout emptiness, target-ID presence in error and whether official exact missing-pattern is recognized. No generic `no such` match authorizes a mutation.
- report safe JSON `A2F_MARKER_FREE_STAGE_DIAGNOSTIC`, source checksum status, ordered stages/failed stages, cleanup evidence proof and `marker=ABSENT/EXISTS`; if all PASS now, treat previous subprocess as transient/unknown and do NOT assume automatic permission to rerun; seek a new guarded decision.
- Distinguish source-only underlying guard repairs from operational reruns. If exact absence format mismatch is proven, one consolidated A2G source-only patch to accept only narrowly verified exact-ID missing responses with negative tests; ensure preflight reports specific subprocess-stage safe code, does not consume marker, and protect cleanup evidence. If another stage failed, repair that issue based on its label. Do not insert an unlimited retry loop.

No new user authorization is required for a passive no-write diagnosis in the existing approved scope. Actual new A2F execution requires a separate decision after diagnosis, not automatic A2F retry.

Current Step05 ACTIVE, security/hosted HOLD, production OFF/NO-GO.
