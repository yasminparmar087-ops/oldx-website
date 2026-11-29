# BAJUTO Step05 — H2AU exact runtime preflight failure: existing Grype DB status 30s timeout

Date: 2026-11-29 ~17:37 IST. Owner-supplied WSL root screenshot of the previous one-time read-only failure-stage inspector. Branch: `security-hardening-review`. Parent: `docs/OLDX_STEP05_H2AU_RUNTIME_COMMAND_FAILED_STAGE_PENDING_2026-11-29.md`.

## Actual results

```text
FAILED_STAGE=EXISTING_DB
FAILED_EXIT_CODE=-9
FAILED_TIMEOUT=True
OUTPUT_TRUNCATED=True
SUMMARY_VERIFIED=True
READ_ONLY=COMPLETE_NO_NETWORK_NO_SCANS_NO_WRITES
```

This classifies the first local child preflight command failure as the **Grype DB status check**, not Docker info or local images. Prior H2AU parent checksum matched, all four Mediator/Gateway/Backend/Reader pinned manifest proof receipts COMPLETE with HTTP200 and saved files. H2AU child runtime preflight marker consumed, main runtime marker NOT_FOUND; no Mediator runtime and no three new scans have evidence. No more OAuth, registry GET, old Grype scans/builds/pulls/cleanup should be repeated.

## Critical source-level nuance verified from exact frozen blobs

`scripts/step05_h2au_recovery_runtime_once_20261129.py` blob `baee01ad40a25fbb6fad48a97a90aeed8a8d0504` calls:

```python
commands.call(["grype","db","status","-o","json","--config",str(evidence/"grype-config.json")]).need("EXISTING_DB")
```

without an explicit timeout. `scripts/step05_h2am_acceptance_support.py` blob `b9b57daa9a5b5f0304afc9cfc758630793454c07` has `Commands.call(...,timeout=30)`: after 30 seconds, it sets `timed_out=True,reason="TIMEOUT"` and kills process; negative return code can be -9. The helper sets `truncated=overflow[0] or reason is not None`. **Therefore `OUTPUT_TRUNCATED=True` DOES NOT by itself prove large or oversized output**, because timeout alone sets that flag; it should not drive output-size-limit changes without additional evidence. `COMMAND_FAILED` does not establish corrupt/missing/stale DB or a Grype bug, only failure to finish by the 30s local limit.

Official Anchore/Grype configuration (published reference https://oss.anchore.com/docs/reference/grype/configuration/ ) documents `db.validate-by-hash-on-start=true` and age validation as separate defaults; do NOT disable DB hash validation, loosen identity binding, perform Grype DB update, network download or claim DB validation success. The actual delay's mechanism remains UNKNOWN. The owner uses a comparatively constrained local Windows10/WSL laptop, so bounded slower IO is plausible but unproven.

## ONE H2AV additive runtime-only source plan; speed and no-repeat

Conduct **one consolidated SOURCE-ONLY Codex task** in `security-hardening-review`. Read AGENTS/latest Handoff, exact H2AU source and this receipt, frozen OCI identity/historical Mediator report and Issue #17.

1. Add *new* default-OFF `H2AV` **runtime-only** continuation **using already-frozen H2AU proof bytes and checked prior parent SHA**. No OAuth, cached USER-token access, SDK, artifact-registry manifest requests, pulls, builds, cloud changes, or repeat original H2AU/H2AQ/H2AT/H2AM/H2AN/H2AJ actions.
2. Guard against replay: verify H2AU prior parent exact scope+summary checksum and 4/4 role raw SHA/config/historic proof files/roles/GET receipts; enforce H2AU child runtime preflight consumed marker and main runtime NOT consumed, original failure `EXISTING_DB`/timed-out with unchanged private evidence SHA; fail closed on any mismatch. Preserve originals immutable.
3. Only distinct action in NEW H2AV namespace may perform a future strictly bounded local Grype DB status with **explicit extended timeout chosen from passive DB/cache size/CPU considerations, e.g. <=180s** and no update/pull/network; maintain hash/age validation and DB identity/validity checks, stdout/stderr limits and redaction. Stop on any further timeout or invalid DB (one-attempt no retry), do not bypass. Never assume `truncated=True` means oversized output; source should separate `reason=TIMEOUT` from actual byte overflow. Verify Grype command arguments for exact installed v0.122.1.
4. If DB status PASS and all preflight identity checks pass, conditionally run Mediator OFF runtime **without rescanning** and three previously NOT_RUN Gateway/Backend/Reader Grype scans+OFF runtime under original bounded CPU/memory/health/SIGTERM/OOM/owned cleanup and exclusive new markers. If proving all local image IDs or DB validity fails, STOP not workaround. No automatic CVE acceptance, no changing Default-OFF production/Cloud.
5. NEW focused offline cases ONLY for exact four proof and history reuse, 30s timeout semantic ambiguity, DB status slower-than-30 but under bounded new cap, no network/no update, real local image/scan guards, anti-replay/no old marker mutation, and output non-leak; do NOT repeat old test groups or run a real Grype DB status or scan in source-only task.
6. Push only new scripts/tests/receipt, AGENTS/latest Handoff/Issue #17, remotely verify final SHA and return **ONE separately approvable H2AV runtime-only command** with hash/identity checks. No live execution authorization by this note; ask owner consent before any new local Grype status and runtime/scans.

Launch stays Step05 ACTIVE; G2/G4/G8/hosted/security HOLD, production OFF/NO-GO. Four saved manifest proofs are a material milestone, not runtime/security release acceptance.


## H2AV source-only result — 29 Nov 2026

Implemented in 5aa26edd01b6076577c79c1c64e8dea3e1d64826. [Canonical H2AV receipt /17 distinct NEW passing offline cases / ONE fresh runtime-only approval and hash-verified command](OLDX_STEP05_H2AV_RETAINED_PROOF_RUNTIME_SOURCE_RECEIPT_2026-11-29.md). Saved proof/hash chain reverified by source, explicit180s DB status cap retains hash/age checks and offline controls, timeout separated from actual overflow. No live Grype/Docker/SDK/registry/Cloud execution; no old attempts changed. DB/runtime/security results remain pending; all HOLD/NO-GO retained.
