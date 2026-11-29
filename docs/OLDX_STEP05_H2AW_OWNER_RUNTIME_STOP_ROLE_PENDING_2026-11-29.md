# BAJUTO Step05 — H2AW owner one-shot runtime STOP after successful preflight, role pending

Date: 2026-11-29 ~18:32 IST; owner WSL-root screenshot after the separately approved ONE H2AW runtime-only command. Branch `security-hardening-review`. Source checkpoint `09e6b7eee44bdfd9a5c908a183ff2344c31e2eac`. Approved scope `docs/OLDX_STEP05_H2AW_OWNER_ONE_RUNTIME_ONLY_APPROVED_2026-11-29.md` at `87721f53ba5c1af9efb1a80b514a7b011c5f0e26`.

## Exact owner terminal lines (not a local rehash)

```text
H2AW_RUNTIME_OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY
H2AW_RUNTIME_FAILURE_CODE=RUNTIME_STOP
H2AW_RUNTIME_FAILED_STAGE=UNKNOWN
H2AW_RUNTIME_TIMEOUT=UNKNOWN
H2AW_RUNTIME_OUTPUT_TRUNCATED=UNKNOWN
H2AW_RUNTIME_BYTE_OVERFLOW=UNKNOWN
H2AW_RUNTIME_CAPTURE_INCOMPLETE=UNKNOWN
H2AW_RUNTIME_EXIT_CODE=UNKNOWN
H2AW_RUNTIME_SUMMARY_SHA256=bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8
H2AW_RUNTIME_MEDIATOR_SCAN=IMPORTED_57_NEVER_RESCANNED
H2AW_RUNTIME_PRIVATE_EVIDENCE=/root/oldx-h2aw-runtime-selective-20261129T130105Z-27237dcd
H2AW_RUNTIME_PRODUCTION=OFF_NO_GO
```

GitHub source `scripts/step05_h2aw_runtime_only_once_20261129.py` immutable `78635d07a8825b6365925d027268c924bdbbb2fd` blob `e049fe8b978e3276dccefe9966ce4f19d7310fde`: preflight performs local Docker info, Grype db status with new exact `v6.x.y` validation/UTC/<=120h age/path/hash check, four local image inspections and Mediator config binding, then exclusively consumes the H2AW main runtime marker, and `Acceptance.run()` imports historical Mediator Grype report before entering Mediator runtime / next scan stages. The `RUNTIME_STOP` source is thrown by `Acceptance.runtime(role,...)` when the role receipt is not COMPLETE. **Therefore preflight gates passed and historical report imported**, but the screenshot by itself cannot identify failing role, primary error/cleanup status or prove another scan/runtime completed. Do not claim all runtime checks passed.

The original previous H2AU four manifest proofs remain COMPLETE with HTTP200 and proof files. No new registry/auth is part of H2AW. The H2AW attempt is **consumed** and MUST NOT be retried, reset or cleaned up by inference. The current local runtime might have left an owned container if cleanup was ambiguous; check only historical private receipts first.

## Exact next action: ONE read-only private H2AW summary / role receipt metadata inspection

- Safely `lstat` exact root-owned private evidence directory and `summary.json`, no symlink/group/other modes, capped 131072 bytes, compute SHA256 and verify exact owner-printed `bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8` BEFORE parsing.
- Verify scope `oldx.h2aw.corrected-child-config-selective.v1`, outcome STOP, `mediatorRescanForbidden=true`.
- Print only hard-coded role keys, safe summary role stage+scan/runtime statuses, one failure role and nested primaryFailure.code and cleanup.status, plus presence and guarded metadata of `mediator/gateway/backend/reader` `-scan.json` and `-runtime.json` private receipts (and `preflight.json`). Never print command output, child raw scan JSON, private logs, Docker config, env, args, secrets/token, container IDs/names, full JSON or exception message.
- Old H2AW marker/evidence remain untouched. NO Docker info, status, logs, Grype execution, Cloud/SDK/registry. If cleanup status UNKNOWN or primary failure source ambiguous, **do not invoke Docker stop/rm** until explicit narrow owned-container review.
- Then choose the minimal future *newly approved* runtime continuation that reuses four proof files, completed scans/runtimes and excludes rescan, when safe; if that cannot be proven, stop with exact unresolved stage. No automatic retries.

Step05 ACTIVE, security/G2/G4/G8/hosted HOLD, production OFF/NO-GO. This checkpoint is documentation only.
