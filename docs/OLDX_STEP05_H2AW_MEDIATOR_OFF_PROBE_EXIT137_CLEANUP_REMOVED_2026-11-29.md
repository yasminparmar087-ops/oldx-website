# BAJUTO Step05 H2AW — Mediator OFF_PROBE docker exec 137; cleanup removed; last safe classification

2026-11-29 ~18:39 IST. Direct owner-supplied WSL root screenshot from one previously specified SHA-verified **read-only** H2AW mediator-runtime.json inspector. Branch `security-hardening-review`, exact immutable source commit `78635d07a8825b6365925d027268c924bdbbb2fd`; previous receipt checkpoint `docs/OLDX_STEP05_H2AW_OWNER_MEDIATOR_COMMAND_FAILED_CLEANUP_REMOVED_2026-11-29.md`.

## Verified-by-owner local output (do not interpret as new live probes)

```text
SUMMARY_VERIFIED=True
FAILED_ROLE=MEDIATOR
FAILED_STAGE=OFF_PROBE
COMMAND_EXIT=137
COMMAND_TIMEOUT=False
COMMAND_TRUNCATED=False
BYTE_OVERFLOW=False
CAPTURE_INCOMPLETE=False
COMMAND_REASON=NONE_OR_UNKNOWN
CONTAINER_WAS_RUNNING=False
CONTAINER_OOM_KILLED=False
CLEANUP=REMOVED
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

H2AW main summary SHA previously matched `bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8`. Evidence exact local directory `/root/oldx-h2aw-runtime-selective-20261129T130105Z-27237dcd`. Prior H2AU four pinned immutable manifest proofs COMPLETE HTTP200; H2AW runtime preflight DB validation and local four image binding passed. Mediator old Grype report imported, not rescanned. Its runtime failed; Gateway/Backend/Reader scans+runtimes NOT_ATTEMPTED. Current first Mediator runtime stage consumed, and its container recorded removed. **Never rerun existing H2AW or prior H2AV/H2AU/auth/registry/scan; never delete old receipt/marker.**

## What code and outcome support (precise boundaries)

- Actual frozen `Acceptance.runtime` executes one `docker run --detach --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 768m --cpus 1 --user 65532:65532`; validates container is running; then **one** `docker exec -i <containerId> /nodejs/bin/node --input-type=module - <role>`, passing the fixed old `PROBE` via stdin. `PROBE` checks loopback port 8080 healthz and OFF Product503 within a 10s loop. Stage `OFF_PROBE` fails if docker exec nonzero/timeout/truncation.
- Actual `COMMAND_EXIT=137`, timeout FALSE, stdout overflow FALSE. Unix return code 137 typically corresponds to SIGKILL of the docker-exec process or its execution context, but the **agent causing SIGKILL is UNKNOWN**. The recorded final Docker state had `Running=False`, `OOMKilled=False` and cleanup `REMOVED`. This does **not** conclusively rule out host-level memory pressure or establish that Node image/runtime logic is defective. Do not suggest blindly increasing timeout, allocating resources or disabling isolation/security.
- The receipt retains private `state.ExitCode`, `shutdown.exitCode`, `oomEvidence`, `logs.exitCode/timedOut/truncated` and **redacted** logs text; no user permission to disclose raw strings, container IDs, logs, commands or credential data. No pending container cleanup action identified from current evidence.

## The single next minimal action

One **read-only** local WSL-root inspection of the *existing* H2AW `summary.json` and `mediator-runtime.json` with immutable summary SHA verification, root-only/private non-symlink checks. Print ONLY hard-coded harmless state fields: `state.ExitCode`, `shutdown.exitCode` (bounded int), `Running`, `OOMKilled`, `oomEvidence` using fixed enum, `logs.exitCode/timedOut/truncated` and 5 fixed booleans for obvious keywords in `logs.stdout/stderr`: `heap out of memory`, `fatal error`, `cannot find module`, `permission denied`, `killed`. **Never print any log bytes, paths, IDs, user/env, names, arguments, or full private JSON**. On failed hash/type check STOP. No Docker, Grype, SDK, registry, network or writes. This bounds the last high-signal local evidence before forming one consolidated H2AX source-only correction path.

After classification: fast **single H2AX source-only** fix/plan with new unique one-shot marker, import 4 proof/DB/local-image and historic Mediator scan, preserve all consumed receipts and cleanup, and only ONE separately approved corrected Mediator runtime then conditionally 3 new role scans/runtimes. Do not perform a blind or automatic replay of failed H2AW mediator; source-only engineering requires no live approval, new execution does. If evidence still inconclusive, distinguish probable root causes and choose one targeted, safe newly approved runtime experiment rather than building many diagnostics.

Step05 ACTIVE; security/G2/G4/G8/hosted HOLD; production OFF/NO-GO. Docs-only checkpoint, no new live approval.
