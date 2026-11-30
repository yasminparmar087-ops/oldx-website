# BAJUTO Step05 — confirmed logging initialization/file-open failure signals from saved A2F startup (2026-12-01)

## Owner's actual new READ-ONLY evidence

On 2026-12-01 ~01:54 IST the owner ran the previously prepared one-shot, **read-only** original START-receipt classifier on native WSL. Actual final JSON from screenshot:

```json
{
  "check":"A2F_LOGGING_ROOT_CAUSE",
  "savedStartVerified":true,
  "signals":["LOG_DRIVER_INITIALIZATION","LOG_FILE_ERROR","LOG_DRIVER_MENTIONED"],
  "startExitCode":1,
  "dockerWrites":false,
  "filesWritten":false
}
```

This comes from original root-private `command-NNNN-base-runtime-START.json`, with its expected SHA12 prefix `1470b564d836`, and earlier user evidence from the last saved exactly-owned Docker `State.Error` showed `SHIM_OR_CONTAINERD` and `LOG_DRIVER` signals with State.Status `created`, exit128, OOMKilled=false.

**Proven subsystem:** the Docker engine failed during the startup path while initializing the logging driver or opening/creating the log file. Not proven: **why** logging initialization/file open failed (underlying filesystem errno, daemon logging configuration, Docker/store behavior), and not proven it is caused by an invalid flag. The role's Node process did not start. `docker logs` also exited1 and failure-dependent cleanup stopped with `A2C_DIAGNOSTIC_LOGS_INCOMPLETE`. The exact owned A2F created container was last found PRESENT_NOT_RUNNING and cleanup UNKNOWN. A2F one-shot marker is CONSUMED. No other role's Docker build ran.

Docker official reference documents `local` driver and `max-size`/`max-file` are valid options; thus do not blindly switch logging driver or weaken security just from these signals: https://docs.docker.com/engine/logging/drivers/local/ and https://docs.docker.com/engine/logging/configure/ . Optional Docker daemon logs are only useful if needed after source/receipt evidence and should be read without changing daemon service/config.

## Next fastest plan using already installed local Codex

Codex CLI 0.172.0 already installed, authenticated and running as **unprivileged** `bajuto-dev`, with local source workspace `/home/bajuto-dev/workspace/oldx-website`. Keep it unprivileged: no root, no docker group, no `/var/run/docker.sock`, no Cloud credentials.

1. Provide Codex only **sanitized** owner screenshot facts and this checkpoint. Need one bounded root-only **original receipt** parser/classifier, NOT new Docker start/probe/build. It should surface *specific safe underlying error cause* beyond `failed to initialize logging driver` and `failed to open/create log file`: use strict allowlist of known error suffixes/errno, no raw paths, secrets, IDs, complete stderr, or generic daemon wrapper. If unclassifiable, report UNKNOWN and fingerprint for follow-up rather than guessing. Current classifier did not match MISSING_FILE, PERMISSION, DISK_IO, INVALID_LOG_OPTION or RESOURCE and cannot infer absence of other untested errors.
2. Review `scripts/step05-stage-a2c-session.mjs` at code SHA `feda69fd2f671e776e7c5c438c67e2b58aa6984e`: its `A2CSession.container` config sets `--log-driver=local`, `--log-opt max-size=1m`, `--log-opt max-file=1`, and failed start cleanup currently requires `docker logs` success before exact stopped container removal.
3. Produce **one consolidated, source-only** evidence-based patch plan covering the true startup failure/engine prereq AND failed-start cleanup reliability: persist primary failure first; tolerate logs failing only in diagnosis while retaining owner/role/attempt/image/source verification, stopped-safe state, nonforce removal ACK and absence proof, no automatic cleanup of existing retained A2F container; keep nonroot/network-none/read-only/caps, immutable image ID/ref, default OFF, one-shot markers, previous scan/proof evidence. If underlying engine issue is environmental and not fixable in source, clearly say so; do not make a source patch and falsely claim a fix.
4. Add only newly affected focused positive/negative offline cases and return a **separate exact-ID stopped cleanup approval packet** and **separate fresh source-SHA-pinned execution approval packet**. Do not run the consumed A2F attempt again. Any current container deletion requires explicit separate owner consent.
5. All source-only edits/pushes must stay on `security-hardening-review` and preserve owner dirty files. No live Docker writes, image pulls, npm installs, scans, registry/Cloud/production changes or new costs.

Step05 ACTIVE. Security G2/G4/G8/hosted HOLD. Production OFF/NO-GO. This is only a verified user-supplied diagnostic screenshot and direction for local Codex—not proof of application runtime PASS.
