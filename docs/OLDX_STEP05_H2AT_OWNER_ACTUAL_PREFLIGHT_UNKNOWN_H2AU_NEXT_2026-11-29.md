# BAJUTO Step05 — H2AT actual preflight UNKNOWN STOP, no auth, no registry GETs

Date 2026-11-29 ~16:09 IST. Branch `security-hardening-review`.
Owner submitted direct WSL root screenshot of the **read-only inspector** run after the original, separately approved, one-shot H2AT A+B+C command.
Original pinned H2AT source `scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py` at `9f315cbef18d809ecf95a63fd5e1755095f330ce`.
Previous initial checksum checkpoint: `docs/OLDX_STEP05_H2AT_OWNER_FIRST_RUN_SUMMARY_PENDING_2026-11-29.md`.

## Exact screenshot-based evidence

```text
SUMMARY_SHA256_MATCH=True
SCOPE_VALID=True
PHASE=PREFLIGHT
OUTCOME=STOP_NO_AUTOMATIC_RETRY
FAILURE_CODE=H2AT_UNKNOWN_STOP
AUTH_RESULT_FILE=NOT_FOUND
RUNTIME_HANDOFF=NOT_ATTEMPTED
RUNTIME_OUTCOME=UNKNOWN
MEDIATOR_STATUS=NOT_ATTEMPTED; MEDIATOR_HTTP=NONE; MEDIATOR_PROOF=NOT_FOUND
GATEWAY_STATUS=NOT_ATTEMPTED; GATEWAY_HTTP=NONE; GATEWAY_PROOF=NOT_FOUND
BACKEND_STATUS=NOT_ATTEMPTED; BACKEND_HTTP=NONE; BACKEND_PROOF=NOT_FOUND
READER_STATUS=NOT_ATTEMPTED; READER_HTTP=NONE; READER_PROOF=NOT_FOUND
AUTH_MARKER=NOT_FOUND
READER_MARKER=NOT_FOUND
PROOFS_MARKER=NOT_FOUND
RUNTIME_MARKER=NOT_FOUND
RUNTIME_PREFLIGHT_MARKER=NOT_FOUND
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

Original H2AT summary SHA256 (as printed on terminal and matched by read-only inspector):
`d168c8d6637a6abffa03eab3be7a482391fb59c420dd0613f969b84af0f45347`
Evidence directory is the exact fixed path `/root/oldx-h2at-recovery-20261129`. Do not print its raw contents, private logs or credentials publicly.

**Grounded conclusion:** First H2AT attempt stopped in PREFLIGHT **before any H2AT auth marker, OAuth CLI/refresh, four OCI GETs, Mediator runtime or three new scans.** The generic `H2AT_UNKNOWN_STOP` is not an actual diagnosis of malformed token or SDK auth failure. Old H2AS reported expired/insufficient; nothing in this screenshot proves supported refresh was attempted. STOP does not prove global non-network operations, only that this one H2AT workflow did not reach auth. Script source prints summary in `finally` both on success and stop. ALL old markers/evidence and source pins must remain untouched. The approved H2AT attempt is still human-consumed and MUST NOT be rerun despite new H2AT marker absence.

## Source review: why the diagnostic is generic

Source `execute()` creates a private summary with `phase=PREFLIGHT`, then inside the initial `try` executes `prepare(ap,base)`, `rt.history()`, `aq.prior_ap(ap)`, proposal/owner/native/DB and existing evidence checks, `preauth_user_metadata`. The first exclusive `AUTH_MARKER` is written **after** these steps; screenshot has no marker.

Catch block:
```python
code=getattr(error,"code","H2AT_UNKNOWN_STOP")
if type(code) is not str or re.fullmatch(r"[A-Z0-9_]{1,100}",code) is None:code="H2AT_UNKNOWN_STOP"
```

Therefore unclassified `FileNotFoundError`, `KeyError`, `AttributeError`, `TypeError` or an exception from imported immutable library can become the same generic code. **Which exception/class/operation actually failed is UNKNOWN.** No real traceback was printed or recorded, by design.

Existing H2AT test15 uses mocks for prepare/history/config/source/SDK and verifies an auth-phase failure. It does not establish actual full preflight completion in current owner's installed WSL state. New focused tests are appropriate; don't rerun 20 tests or old H2AT command to reproduce.

## ONE H2AU focused SOURCE-ONLY engineering task; fastest no-repeat safe recovery

Work only `security-hardening-review`. Read AGENTS.md/latest Handoff, this checkpoint, H2AT receipt/source, previous H2AS/H2AR/AQ history, latest Issue #17. Preserve local dirty Handoff/.firebaserc and all old receipts/markers. Do **NOT** retry original H2AT, source downloads, Cloud auth, SDK, Docker, Grype, artifact registry, scans or production.

1. Fix the *preflight fault* using a fresh **H2AU** additive default-OFF version. Start with careful static source inspection to identify a concrete coding fault in the actual H2AT preflight and any dependency module import/pinning. If no certain root cause, do not invent one; build a **single fail-closed, privacy-safe, read-only preflight classifier** with new distinctive stage enums and tightly hard-coded exception type enums, no exception messages, traceback, paths, arguments, tokens, credential/SDK/private data. Focus on first failure location, not dozens of fresh gates.
2. Source-only inspect/reuse existing H2AT private preflight **structure**, without executing old H2AT code or invoking SDK; if owner-side passive inspection of the existing H2AT evidence source directory would materially settle cause, propose ONE read-only command for that information only, no new CLI authentication. Do not print raw private source/JSON.
3. Keep new H2AU marker/evidence namespace and one-shot approval boundary, with exact historic H2AT first failure summary bytes (SHA above), `phase=PREFLIGHT` / `H2AT_UNKNOWN_STOP`/zero-role/no-marker checks, then inherited H2AS expired cache and other frozen hash history. Original source/markers unchanged. New run needs fresh owner consent even though old AUTH_MARKER absent.
4. Preserve A Owner auth (supported SDK 594.0.1, existing isolated Owner/project, controlled possible OAuth network and cache writes), B four pinned GETs, C conditional OFF-runtime/three new scans, **only after** proven preflight and separate explicit A+B+C consent for H2AU. Never repeat Mediator historical scan or existing build/pull/registry push, no Cloud/IAM/KMS/Firebase/Billing/production.
5. Add only NEW focused offline preflight tests exercising **actual exact dependency source/import chain** and real preflight logic with synthetic private fixtures; verify missing path/import/OS errors become safe actionable classification rather than H2AT_UNKNOWN_STOP, anti-replay old/new marker barriers and no auth on preflight failure. Avoid broad mock-only validation of the stage that failed. No old tests/CI reruns.
6. Commit/push new source/receipt, minimal AGENTS.md/Handoff/Issue #17; verify SHA, return exact remaining blocker and ONE future hash-verified WSL command/approval packet. No live execution or credential files touched in Codex source-only task.

This checkpoint records *diagnostic source plan only*, not a new owner live approval, and does not certify H2AU/Step05 DONE. All G2/G4/G8/security/hosted HOLD; production OFF/NO-GO.


## H2AU source result — 29 Nov 2026

Implemented in 52a61e8e372fc11d800260c23e649413c07aa48a. [H2AU canonical receipt / ONE future fresh approval and hash-verified command](OLDX_STEP05_H2AU_PREFLIGHT_BOUND_FIX_SOURCE_RECEIPT_2026-11-29.md). Proven H2AT historical-report64MiB-to8KiB snapshot recheck fault fixed using closed per-path limits; exact owner's FIRST exception still unrecorded, so safe stage/type classifier added.13 distinct NEW offline cases have passing evidence through real prepared dependency/history/core logic with synthetic files. No old entrypoint/SDK/auth/registry/Docker/scan/Cloud executed; old evidence/markers untouched. No new operational approval assumed; all HOLD/NO-GO retained.
