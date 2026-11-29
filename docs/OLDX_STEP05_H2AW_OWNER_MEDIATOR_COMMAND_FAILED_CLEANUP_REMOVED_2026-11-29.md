# BAJUTO Step05 — H2AW Owner Mediator runtime COMMAND_FAILED, owned cleanup REMOVED

Date: 2026-11-29 ~18:36 IST. Owner screenshot of read-only H2AW private summary and fixed per-role receipt assessment. Review branch `security-hardening-review`; H2AW immutable source `78635d07a8825b6365925d027268c924bdbbb2fd`, code commit `09e6b7eee44bdfd9a5c908a183ff2344c31e2eac`.

## Exact screenshot-grounded facts

```text
SUMMARY_SHA256_MATCH=True
OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY
MEDIATOR_RESCAN_FORBIDDEN=True
FAILURE_CODE=RUNTIME_STOP
FAILED_ROLE=mediator
PRIMARY_FAILURE=COMMAND_FAILED
CLEANUP_STATUS=REMOVED
MEDIATOR_STAGE=RUNTIME
MEDIATOR_SCAN=COMPLETE
MEDIATOR_RUNTIME=FAILED
MEDIATOR_ERROR=COMMAND_FAILED
MEDIATOR_CLEANUP=REMOVED
GATEWAY_STAGE=UNKNOWN; GATEWAY_SCAN=NOT_FOUND; GATEWAY_RUNTIME=NOT_FOUND
BACKEND_STAGE=UNKNOWN; BACKEND_SCAN=NOT_FOUND; BACKEND_RUNTIME=NOT_FOUND
READER_STAGE=UNKNOWN; READER_SCAN=NOT_FOUND; READER_RUNTIME=NOT_FOUND
PREFLIGHT_RECEIPT=PRESENT
DB_VALIDATION_RECEIPT=PRESENT
RUNTIME_MARKER=PRESENT
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

The summary sha matched the earlier owner H2AW terminal print `bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8`; private evidence `/root/oldx-h2aw-runtime-selective-20261129T130105Z-27237dcd`. No new network or scan in this inspection. Current confirmed milestone: four pinned immutable H2AU manifests and local Grype DB/image preflight PASS, historic Mediator scan imported, **Mediator runtime FAILED but its named container cleanup was recorded as REMOVED**, no Gateway/Backend/Reader scans attempted. Do NOT misinterpret historical scan as a fresh scan. No automatic rerun of H2AW, earlier OAuth/OCI GET or Grype DB status; all original markers/evidence immutable.

## Source-grounded next narrow question

Frozen H2AW `Acceptance.runtime` source records `mediator-runtime.json` with `primaryFailure.code=COMMAND_FAILED`, `primaryFailure.detail.stage`, `exitCode`, `timedOut`, `truncated`, plus support `reason`, `byteOverflow`, `captureIncomplete`; current user's read-only inspector checked **only code and cleanup status**, so exact `detail.stage` and exit semantics remain UNKNOWN. Source `command(...).need("CONTAINER_START")` for `docker run` or `command(...).need("OFF_PROBE")` for `docker exec` are probable direct `COMMAND_FAILED` candidates. Do not assert either without exact receipt. Frozen source also stores container state/oom/cleanup receipt under private JSON; do not reveal IDs/names, logs, args or stderr.

### NEXT one bounded read-only WSL-root inspector only

- Exact fixed directory, stat root-owned private non-symlink, summary.json <=131072 and SHA256 verify exact `bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8` BEFORE parsing.
- Read ONLY `mediator-runtime.json` as root-owned private regular (<=131072), check `scope=oldx.h2aw.corrected-child-config-selective.v1`, role `mediator`, status `FAILED`, `primaryFailure.code=COMMAND_FAILED`, `cleanup.status=REMOVED`. Print only allowlisted `primaryFailure.detail.stage` (CONTAINER_START or OFF_PROBE; otherwise UNKNOWN), integer exitCode, booleans timedOut/truncated/byteOverflow/captureIncomplete, reason from strict enum, optional state Running/OOMKilled and known shutdown exitCode. No full receipt, stderr/stdout/logs, private paths, container IDs/names, secrets or image refs in output.
- If evidence integrity or shape mismatch, STOP with only generic safe code. No Docker or Grype commands and no old attempt replay. If cleanup receipt REMOVED, don't issue additional stop/rm; any future diagnostic against Docker requires new scope/approval and careful ownership.

After identifying precise failed stage and exit, choose one minimal fresh, separately approved runtime-only code correction or continuation, reusing four saved manifests, preflight proofs and Mediator historic scan; preserve all failed role receipts. Do not run future mediator scan again. Step05 ACTIVE; G2/G4/G8/security/hosted HOLD, production OFF/NO-GO.

This checkpoint is docs-only, **not** any new live approval.
