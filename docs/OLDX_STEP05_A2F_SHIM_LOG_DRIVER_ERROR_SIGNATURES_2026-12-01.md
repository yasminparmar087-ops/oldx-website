# BAJUTO Step05 — A2F START log-driver plus shim/containerd signatures (1 Dec 2026 ~01:46 IST)

This checkpoint records user owner screenshot output of one read-only root WSL `A2F_ORIGINAL_ERROR_SIGNATURES` diagnostic. It did **not** create/run/remove any Docker container, change any image or marker, or modify evidence.

```json
{
 "check":"A2F_ORIGINAL_ERROR_SIGNATURES",
 "historyVerified":true,
 "START":{"exitCode":1,"error":{"genericDockerWrapper":true,"specificSignals":["SHIM_OR_CONTAINERD","LOG_DRIVER"],"errorLength":250,"errorHash12":"1470b564d836"}},
 "LOGS":{"exitCode":1,"error":{"genericDockerWrapper":true,"specificSignals":["UNCLASSIFIED"],"errorLength":83,"errorHash12":"73cd41bda8d9"}},
 "savedOwnedInspections":2,
 "lastSavedState":{"status":"created","exitCode":128,"error":{"genericDockerWrapper":false,"specificSignals":["SHIM_OR_CONTAINERD","LOG_DRIVER"],"errorLength":128,"errorHash12":"0a42d7da1594"}},
 "dockerWrites":false,
 "filesWritten":false
}
```

**What we can conclude:**
- The *same* **containerd/shim + logging driver** signal appears in original saved START stderr and the *last saved exactly-owned* Docker `State.Error`. Startup died before the Node.js probe; it did not run. This is more specific than earlier generic `DOCKER_DAEMON` classification which matched only `Error response from daemon:`.
- The LOGS command independently exited 1, but a classifier found no specific cause. Do not assume the same underlying reason without the private string.
- Container previously inspected after this attempt is `PRESENT_NOT_RUNNING`, `State.Status=created`, `ExitCode=128`, `OOMKilled=false`; cleanup `UNKNOWN` because `scripts/step05-stage-a2c-session.mjs` required successful `docker logs` during failed-start cleanup. A2F marker is **CONSUMED**, all four candidate builds NOT_RUN. No new build or removal authorized.
- Historical create command at source `feda69fd2f671e776e7c5c438c67e2b58aa6984e` pins `--log-driver local --log-opt max-size=1m --log-opt max-file=1`. **Official Docker docs say the `local` driver and those option keys are supported**, so the mere presence of flags is **NOT** itself a bug. See https://docs.docker.com/engine/logging/drivers/local/ ; https://docs.docker.com/engine/logging/configure/ .
- **NOT proved** whether failure is log-driver setup/permissions, internal containerd `log.json` handling, Docker image/executable, or other shim startup condition. These signals identify a subsystem, not an exact cause.

## Next single small read-only action — extract specific failure subtype from SAVED bytes only

Owner may use a short root-only Python command to read ONLY already saved private `base-runtime-START` receipt and final saved exactly-owned INSPECT `State.Error`, stripped of generic `Error response from daemon` prefix. Report safe allowlist subcategories for `failed to initialize logging driver`, `unsupported/unavailable logging driver`, `log read`, `failed to create shim task`, `containerd/runc init`, `permission`, `no such file`, `mount/overlayfs`, `cgroup`, `file descriptor`, `disk space`, `driver configuration`, plus stable fingerprints. Do not echo raw error text, paths, IDs, tokens, stdout, environment. No `docker start/logs/inspect` needed: previous saved inspect already enough to match the failure; do not query Docker again.

Pass only this sanitized classification into the already installed **unprivileged local Codex** in `/home/bajuto-dev/workspace/oldx-website` (source `security-hardening-review`). Codex should separately analyze the frozen source's `--log-driver local` flags, failure-cleanup requirement for logs success, and two launch error signatures; propose ONE consolidated **source-only** repair (or explicit environment prereq if signal proves one) with changed-only fixture tests. Do not weaken network-none, nonroot, readonly, capabilities, image identity, STOP/no-repeat or delete markers. If subtype remains ambiguous, be explicit and STOP; do not guess and create a new one-shot marker.

The retained created A2F Runtime Node container requires separate **explicit** owner approval for precisely owned stopped-safe nonforce removal plus acknowledgement/absence proof. After successful cleanup and new source SHA, a new execution must receive separate owner approval. No automatic Docker write or test run now.

Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF; no new cost.
