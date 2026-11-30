# BAJUTO Step05 — A2F saved START/LOGS evidence classified; generic Docker-daemon wrapper is NOT a root cause (2026-12-01)

Owner WSL Root screenshot around 01:39 IST after local Codex CLI 0.172.0 installed and user `bajuto-dev` ChatGPT login succeeded, Codex read-only source-only first review completed. The user ran bounded root-side **read-only** evidence classifier against the consumed A2F attempt and exact owned container. Results:

```json
{
 "check":"BAJUTO_A2F_SAVED_STARTUP_EVIDENCE",
 "historyVerified":true,
 "marker":"CONSUMED",
 "commands":{
  "CREATE":{"exitCode":0,"timeout":false,"overflow":false,"errorCategory":"EMPTY"},
  "START":{"exitCode":1,"timeout":false,"overflow":false,"errorCategory":"DOCKER_DAEMON"},
  "LOGS":{"exitCode":1,"timeout":false,"overflow":false,"errorCategory":"DOCKER_DAEMON"}
 },
 "ownedContainer":"PRESENT_NOT_RUNNING",
 "state":{"status":"created","exitCode":128,"oomKilled":false,"errorCategory":"OTHER"},
 "cleanup":"UNKNOWN",
 "cleanupFailure":"A2C_DIAGNOSTIC_LOGS_INCOMPLETE",
 "dockerWrites":false
}
```

**Important:** the classifier's `DOCKER_DAEMON` category is NONDIAGNOSTIC here. It checks for the substring `daemon`, which matches the usual Docker wrapper `Error response from daemon:` for **all** types of failures; it does NOT prove the Docker service/socket is broken. Earlier preflight Docker context/info/API and local image lookups passed, and Docker `create` succeeded. The actual failure-specific phrase is still present in owner-private `command-NNNN-base-runtime-START.json` and `-LOGS.json`, with `State.Error` in preserved inspect output. Container remains present and *created*, not running, has exit128 and OOMKilled false. Do not infer a Node binary problem, daemon problem, lack of memory, or wrong image from this information.

## Source-grounded diagnosis/fix gate

Frozen source `feda69fd2f671e776e7c5c438c67e2b58aa6984e`:
- `scripts/step05-stage-a2c-session.mjs` persists immutable `command-NNNN-base-runtime-{CREATE,INSPECT,START,LOGS}.json` before returning.
- `this.need(['start',id],key+'-START')` raised A2C_BASE_RUNTIME_START_EXIT_NONZERO.
- On failure cleanup it calls `logs`; `commandFailure(logs)` raises `A2C_DIAGNOSTIC_LOGS_INCOMPLETE` *before* attempting exact nonforce cleanup. The present container requires a separately owner-approved exact-ID stopped-state cleanup with removal acknowledgement AND absence proof, not a manual `docker rm` or global prune.
- The old A2F marker is CONSUMED. No Mediator or remaining 3 role builds, npm or source checks were reached. Security HOLD and production OFF.

## Next quickest safe step: one targeted owner-root read-only evidence classifier WITHOUT broad daemon match

- Reread saved START and LOGS error strings + latest saved INSPECT State.Error **locally only**, cross-verify marker scope/source/attempt/private receipt owner/no symlink and exact container/image/owner labels; do not rerun `docker start` or even `docker logs`.
- Strip generic `Error response from daemon:` wrapper BEFORE classifying actual tail. Output only bounded enum signals covering OCI/containerd/runc shim, exec missing/ENOENT, permission/security/AppArmor/SELinux, cgroup/volume/rootfs/space/readonly, network, log driver, Docker daemon connectivity vs generic response, and a stable hash for correlating each saved string. Never print raw paths, credentials, IDs, full stderr or container logs. If signals ambiguous report `UNKNOWN` and ask local owner-side Codex to inspect a deliberately sanitized private handoff (never send unfiltered raw private evidence to public GitHub).
- On evidence-based root cause, have local `bajuto-dev` Codex prepare ONE consolidated source-only startup correction AND fix fatal failed-start cleanup dependency on successful docker logs; add changed-only negative tests. Preserve all markers/old proofs and new source SHA. No new live container operations or rebuild without separate approval.

The local Codex CLI is confirmed available to `bajuto-dev`, with a separate workspace. No reason to buy infrastructure. Avoid changing engine daemon configs or loosening security before diagnosis.

This checkpoint is only screenshot evidence and source analysis, not new owner-approved Docker write or runtime success. Step05 ACTIVE · security HOLD · production OFF.
