# BAJUTO Step05 — H2AU owner runtime preflight COMMAND_FAILED, 4/4 proofs preserved

Date 2026-11-29 ~17:35 IST. Owner actual WSL root screenshot after a previously approved single read-only local runtime failure inspector. Branch `security-hardening-review`.

## Exact screenshot result

```text
CHILD_STATUS=STOP
CHILD_EXIT=2
CHILD_TIMEOUT=False
LOG_SHA256_MATCH=True
RUNTIME_LOG_STOP=NOT_AVAILABLE
RUNTIME_LOG_OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY
RUNTIME_EVIDENCE_COUNT=1
RUNTIME_SUMMARY_SHA_MATCH=True
RUNTIME_SCOPE_VALID=True
RUNTIME_OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY
RUNTIME_FAILURE_CODE=COMMAND_FAILED
RUNTIME_PREFLIGHT_RECEIPT=NOT_FOUND
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

This **confirms a local child preflight command failure** after parent H2AU acquisition had four manifests COMPLETE, 200 and proofs present. H2AU runtime-preflight marker consumed, runtime marker absent. No new runtime/scans were evidenced; no repeat of historical Mediator scan is allowed. No retries of any H2AU or older auth/proofs or runtime-preflight.

## Source-grounded cause narrowing

Exact frozen `scripts/step05_h2au_recovery_runtime_once_20261129.py` blob `baee01ad40a25fbb6fad48a97a90aeed8a8d0504`: after `Session.consume(PREFLIGHT_MARKER,...)`, local preflight commands are:
1. `commands.call(["docker","info","--format","{{.OSType}}"]).need("LOCAL_ENGINE")`.
2. `commands.call(["grype","db","status","-o","json",...]).need("EXISTING_DB")`.
3. For each role, `commands.call(["docker","image","inspect",REFS[role]]).need("FOUR_EXISTING_LOCAL_REFS_NO_PULL")`.

Frozen `scripts/step05_h2am_acceptance_support.py` `Result.need(stage)` raises `Stop("COMMAND_FAILED", self.error(stage))` if nonzero/timeout/truncation, placing safe `stage`, `exitCode`, `timedOut`, `truncated`, and potentially sensitive `stdout`, `stderr` inside the private `failure.detail`. H2AU private runtime `summary.json` includes that `failure.detail` but the former inspector printed only `failure.code`. Thus **exact failed stage and numeric status can be read without printing private logs or command stderr**. Do not infer Docker daemon absent, Grype DB invalid, or local image not found until stage is read.

## Next ONE fixed read-only inspector

Use root-only stock Python -I -B, no SDK/network/Docker/Grype invocation. Verify private parent log root-owned regular capped <=65536 and child-result JSON capped <=4096, match parent child-result `outputSha256` against log, parse EXACTLY one private H2AU runtime directory from the anchored sanitized `H2AU_RUNTIME_PRIVATE_EVIDENCE=/root/oldx-h2au-runtime-selective-YYYYMMDDTHHMMSSZ-8hex` log line, and parse the private runtime `summary.json` (<=131072) only if its sha matches exactly one `H2AU_RUNTIME_SUMMARY_SHA256=64hex` log record. Print only `failure.code` from fixed enum, `failure.detail.stage` from fixed set `LOCAL_ENGINE`, `EXISTING_DB`, `FOUR_EXISTING_LOCAL_REFS_NO_PULL` (else UNKNOWN_STAGE), `exitCode` integer bounded, `timedOut` boolean, `truncated` boolean. Do not emit `stdout`/`stderr`, arguments, env, filesystem paths, private manifests/credentials, token, full summary, tracebacks. On failed safety check STOP, no retry.

If stage `LOCAL_ENGINE`, next remedy likely Docker daemon/socket connectivity; if `EXISTING_DB`, offline DB validity or Grype invocation; if `FOUR_EXISTING_LOCAL_REFS_NO_PULL`, a missing local pinned image. Those are conditional hypotheses, not screenshot-established facts. Next engineering action should reuse all four immutable H2AU proof files and restrict to new runtime-only namespace after separate owner consent, not reauth/reGET/re-scan. It must respect existing owner local state, local engine, Grype DB and image conditions; never weaken proof/identity/cleanup guards.

Step05 ACTIVE; security/hosted/G2/G4/G8 HOLD; production OFF/NO-GO. This note does not constitute new live authorization.
