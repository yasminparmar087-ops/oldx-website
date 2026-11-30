# BAJUTO Step05 — A2E both pinned bases PASS; first runtime Node isolation FAIL, cleanup UNKNOWN

30 Nov 2026 ~20:50 IST. Source: actual owner WSL screenshot following exactly one owner-approved A2E run. Approved source `e19abeeb3dd955c45c1e37bb38cee7f58fd0db43`; checkout source revision shown `73ee3a2fa2a21e5d5ce1b001934e0599ada13ac0`. Exact `scripts/step05-stage-a2e-once.mjs` SHA256 printed OK. A2E global marker has been claimed before the pinned-base phase. **DO NOT rerun/erase the A2E marker**, previous A2C/A2D markers or private proof directories.

## Owner screenshot results

- `scope=oldx.stage-a2e.builder-only.mediator-first.v1`, `phase=PINNED_CACHED_BASES`, `status=STOP_NO_RETRY`, `production=OFF`, `security=HOLD`.
- Source/Windows physical D: storage/Linus ext4/Docker free gates passed: `physicalFreeBytes=63692005376` (~59GiB), `linuxFreeBytes=dockerFreeBytes=996176515072`. Windows stderr notice classified nonfatal and structured storage passed.
- `preflight.baseAcquisitionRecords.builder.status=PASS`, `stage=COMPLETE`, `builderPull=COMPLETE`, `download.exitCode=0`, timeout/overflow false, category COMMAND_COMPLETE. Builder exact `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`, `linux/amd64`, Docker RepoDigest/platform+selected local ID validated (not an independent raw OCI proof).
- `preflight.baseAcquisition.runtime` reused previously approved exact Distroless `gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec`; `runtimePull=FORBIDDEN` and repository-digest/platform/ID verified. No new runtime download.
- First `baseProbes.runtime` `kind=node,status=FAILED,cleanup=UNKNOWN,cleanupFailure=A2C_ISOLATION_UNKNOWN`; global `failure=A2C_ISOLATION_UNKNOWN`.
- `baseProbes.builder` not yet run; no npm dependency check, source-import check, Mediator candidate build/OFF runtime or Gateway/Backend/Reader build. All four candidate roles NOT_ATTEMPTED. Actual pinned base Node version **not** accepted by runtime probe, do not claim Node24 PASS.
- Because cleanup UNKNOWN, an owned isolated Node probe container **may still be present**, even though it was created with security options. Never infer removal or delete manually.

## Exact source-level boundary (checked at immutable e19abee...)

`scripts/step05-stage-a2c-once.mjs` lines81–88 calls `session.container({key:'base-runtime',role:'base-runtime',image:id,kind:'node',nodePath:base.node,...})` and stops if result status or cleanup not PASS. `scripts/step05-stage-a2c-session.mjs` `A2CSession.container()` claims a new `base-runtime-runtime.marker`, constructs an OFF/no-network/read-only/UID65532/limited container, then checks local inspect via `verifyContainer()`. The same check is used during cleanup before `docker rm`. `scripts/step05-four-role-candidate-support.mjs` `verifyContainer` emits `ISOLATION_UNKNOWN` on any mismatch among:
```text
Config.User=65532:65532
Config.Env contains OLDX_H2AH_ENABLED=false
HostConfig.NetworkMode=none
HostConfig.ReadonlyRootfs=true
HostConfig.PortBindings falsy
HostConfig.Binds falsy
Mounts empty
HostConfig.PidsLimit=128
HostConfig.Memory=805306368
HostConfig.MemorySwap=805306368
HostConfig.NanoCpus=1000000000
HostConfig.CapDrop contains ALL
HostConfig.SecurityOpt contains no-new-privileges or no-new-privileges:true
```
**Not yet known which single predicate actually failed.** Important pitfall: valid Docker inspect may represent an empty port/bind object as `{}`/`[]`, which is truthy in JS; that can fail `!h.PortBindings`/`!h.Binds` while the underlying access remains empty and safe. This is **hypothesis only**, not proof from private receipt. Could also be a real misconfigured or unsupported security control; never weaken flags without evidence.

`A2CSession.call` saves each bounded private Docker inspect to `command-NNNN-base-runtime-INSPECT.json` in the same root-owned 0700 A2E evidence directory. `base-runtime-runtime.json` and `summary.json` retain primaryFailure, cleanupFailure, inspect history and the A2E global marker's `attempt` key. Private files are 0600. Existing saved evidence suffices to classify the exact mismatched check **without repeating a Node container/probe, pull, build or scan**.

## ONE next safe diagnostic (do not launch A2E again)

Use one **read-only**, root-only evidence classifier:
1. Verify marker `/root/.oldx-step05-stage-a2e-once-20261130` owner/private/no symlink, exact A2E scope, approved source SHA and 24hex attempt, then verify root-owned private attempt dir `/root/oldx-stage-a2e-<attempt>` and summary's phase/status/failure match. This avoids guessed `/root/oldx-stage-a2e-source-<suffix>`.
2. Read only existing bounded `base-runtime-runtime.json` and `command-[0-9]{4}-base-runtime-INSPECT.json` under that private directory. Ensure Docker inspect row ID, name and labels belong **exactly** to `oldx-a2e-base-runtime-<attempt>`. Re-evaluate the original finite `verifyContainer()` security predicates and print **ONLY failing predicate names**, count of already-saved inspections, primaryFailure, cleanup code/status; NEVER raw host paths, Docker JSON, IDs, env values or logs. If no valid saved inspection, output UNKNOWN with no guesses.
3. If verified owned container ID exists in saved receipt, optionally make **ONE** read-only local `docker container inspect <owned ID>` to confirm whether the old container remains, and print only `PRESENT_RUNNING`, `PRESENT_STOPPED`, or `NOT_CONFIRMED_ABSENT`. Do NOT use `docker stop/rm` or any other Docker write.
4. If predicate is a representation-only empty `PortBindings:{}/Binds:[]` mismatch, create **ONE** source-only consolidated A2F fix: verify **semantically empty** mapping/list with strict negative tests (real network or bound ports must STOP). If actual security flag is missing, fix secure Docker create/runtime instead of weakening expectation. If cleanup is UNKNOWN, prepare a narrowly scoped, **separately owner-approved** cleanup with immutable ID/label checks; never bypass owner-scoped cleanup.
5. New A2F marker only after source correction and explicit owner consent. Reuse two successful verified Docker bases, no re-pull, reuse same packaging/provenance and Mediator-FIRST conditional 3. No Docker or npm execution during source-only Codex.
6. Preserve old A2E/A2D/A2C markers, previously scanned Mediator image, GitHub Issue#17 and all private receipts.

This checkpoint documents owner-observed data but does NOT authorize new builds, pulls, Cloud calls or cleanup. Step05 ACTIVE, security/G2/G4/G8/hosted HOLD, production OFF/NO-GO.
