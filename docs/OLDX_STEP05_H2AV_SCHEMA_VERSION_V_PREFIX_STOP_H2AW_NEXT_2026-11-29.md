# BAJUTO Step05 H2AV — actual schema-format STOP; confirmed Grype v0.122.1 vs validator mismatch; H2AW recovery

Date: 2026-11-29 ~18:12 IST. Owner supplied WSL root screenshot after the separately approved ONE H2AV runtime-only execution on review branch. Current branch before this note was `4ce8a73e49c6e1ad850819094ea5095985f13c99`.

## Actual WSL screenshot evidence

```text
H2AV_RUNTIME_OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY
H2AV_RUNTIME_FAILURE_CODE=EXISTING_DB_SCHEMA_UNSUPPORTED
H2AV_RUNTIME_FAILED_STAGE=UNKNOWN
H2AV_RUNTIME_TIMEOUT=UNKNOWN
H2AV_RUNTIME_OUTPUT_TRUNCATED=UNKNOWN
H2AV_RUNTIME_BYTE_OVERFLOW=UNKNOWN
H2AV_RUNTIME_CAPTURE_INCOMPLETE=UNKNOWN
H2AV_RUNTIME_EXIT_CODE=UNKNOWN
H2AV_RUNTIME_SUMMARY_SHA256=adcf288c9c5a8808f72025b6ac6e51079386b9dfce73801c016dda1d7de5f70f
H2AV_RUNTIME_MEDIATOR_SCAN=HISTORICAL_ONLY_NOT_IMPORTED_NO_RESCAN
H2AV_RUNTIME_PRIVATE_EVIDENCE=/root/oldx-h2av-runtime-selective-20261129T124104Z-73219b0d
H2AV_RUNTIME_PRODUCTION=OFF_NO_GO
```

The console SHA/receipt is **not independently rehashed locally by the assistant**; preserve the printed 64-character checksum and exact root-private evidence path for future read-only verification. The H2AV executable was invoked and exited with STOP; no completed current DB verification / local runtime or three new scans are established. Existing four H2AU saved immutable child manifests were complete in prior SHA-verified owner evidence; H2AV source confirms it re-verifies those before creating its new runtime evidence. Historical Mediator Grype scan MUST NOT be rerun. H2AV preflight marker was consumed before Grype status; H2AV main runtime marker status not separately observed—do NOT infer absence from missing scan report alone; preserve all markers and receipts. NEVER repeat this approved H2AV attempt.

## Precise, independently confirmed source bug (no guessing about schema)

- Frozen H2AV support `scripts/step05_h2av_runtime_support.py` at immutable source commit `5aa26edd01b6076577c79c1c64e8dea3e1d64826` blob `fcb17b10c9997d1f15e7bef23b47afca4efea83e`:

```python
if not isinstance(status.get("schemaVersion"),str) or re.fullmatch(r"6\.[0-9]+\.[0-9]+",status["schemaVersion"]) is None:
    raise Stop("EXISTING_DB_SCHEMA_UNSUPPORTED")
```

- Official exact Grype **v0.122.1** code `grype/db/v6/installation/curator.go` sets `SchemaVersion: d.SchemaVersion.String()`, `grype/vulnerability/provider.go` serializes that as JSON `schemaVersion` string, and `internal/schemaver/schema_ver.go` defines `func (s SchemaVer) String() string { return fmt.Sprintf("v%d.%d.%d", s.Model, s.Revision, s.Addition) }`. Therefore Grype emits **`v6.X.Y`**, whereas this H2AV validator accepts only **`6.X.Y`** (no `v`), an impossible match against a normal v6 status. These official source files were directly fetched, NOT inferred from a generic docs page:
  - https://github.com/anchore/grype/blob/v0.122.1/internal/schemaver/schema_ver.go
  - https://github.com/anchore/grype/blob/v0.122.1/grype/db/v6/installation/curator.go
  - https://github.com/anchore/grype/blob/v0.122.1/grype/vulnerability/provider.go

The outcome code is reached after `status.valid is True` and `status.error` empty, so the command itself returned successfully under the bounded check and the rejection was the H2AV **schema-format source policy**, not the previous command timeout. This does **not** establish the DB's actual exact version, built time, validated age or path; the first rejection occurs before these checks. No local DB corruption is proven.

## Fastest next action — ONE H2AW SOURCE-ONLY narrow additive runtime continuation, NOT more diagnostics loops

Work on `security-hardening-review` only; read AGENTS/latest Handoff and this file plus H2AV source receipt, H2AU four proofs and source; no old tests/builds/scans/network/token/Grype/Cloud reruns.

1. Create a MINIMAL **H2AW** versioned, default-OFF, new one-shot runtime-only source. Reuse all H2AV crypto/history/OCI/local-image/offline-DB/security/cleanup functions unchanged where possible, but with an exact `schemaVersion` policy that accepts *only* `v6.<nonnegative integer>.<nonnegative integer>`, using a full match (e.g. `r"v6\.[0-9]+\.[0-9]+"`). Reject `6.1.3` (not the real Grype v0.122.1 status output), v5, v7, malformed or wrong types. **Do not** delete/bypass Grype schema, built UTC, <=120h age, path, owner/symlink, checksum-valid or no-update/no-network checks to force PASS.
2. Preserve H2AV consumed preflight/any runtime markers and private evidence **immutable**; insist exact previous H2AV summary checksum, source blobs and `EXISTING_DB_SCHEMA_UNSUPPORTED` outcome, plus previous H2AU 4/4 pinned manifests and no completed runtime/scan stages. If earlier H2AV marker records or receipts are ambiguous, STOP with safe stage code. No H2AV or H2AU replay.
3. If existing H2AV local Grype status command receipt can be cryptographically verified and has sufficient unredacted, allowlisted schema/build/path/valid data, consider reusing it *only if* it safely proves current DB identity/validity and age at next execution; otherwise **one new H2AW-only offline Grype DB status** <=180s is permitted AFTER distinct future owner approval, not now. No DB download/update or duplicate historical Mediator scan. A fresh status check is preferable to an unproven stale/partially redacted receipt; use evidence not assumptions.
4. Only if all exact prior-proofs, new/current DB, four existing local image IDs, and Mediator original report/config identity checks pass: conditional new scoped Mediator OFF-runtime with historic imported scan and three previously missing Gateway/Backend/Reader scans + OFF-runtimes. Keep CPU/memory/nonroot65532/network-none/read-only/PID/health/SIGTERM/OOM/owned cleanup/no other-container prune controls, and fail-closed STOP/NO-RETRY.
5. NEW targeted offline tests for actual official `v6.1.3` acceptance and nearby invalid variants, DB UTC/age/path/mode/checksum requirements, immutable four proof parent, source tamper/old/new consumed markers and production OFF. Use the ACTUAL corrected executable validation in tests (not mocked-only). Do not rerun previous 17 or historic scan/test groups.
6. Push new source/receipt, minimal AGENTS/Handoff/Issue #17, remotely verify SHA, return **one** separate narrow owner approval packet and **one** source-blob/hash-verified WSL-root command. Do **not** execute SDK/Grype/Docker/registry/Cloud work during source-only engineering; no previously granted H2AV approval applies to H2AW.

Current Step05 ACTIVE, security/G2/G4/G8/hosted HOLD, production OFF/NO-GO. Four saved manifest proofs are a real milestone, not final local runtime or security PASS. Use source-only minimal fix instead of creating a long new chain of diagnostics.


## H2AW source-only result — 29 Nov 2026

Implemented 78635d07a8825b6365925d027268c924bdbbb2fd. [H2AW canonical receipt /10/10 NEW focused PASS / ONE new approval and hash-verified runtime-only command](OLDX_STEP05_H2AW_V6_SCHEMA_RUNTIME_SOURCE_RECEIPT_2026-11-29.md). Actual corrected validator accepts only v6.x.y; all other support checks byte-identical. Prior AV exact STOP/source/marker and no-runtime/scan gates added without a diagnostic loop. No live tools/auth/registry/Cloud; old evidence immutable. Actual DB/runtime/3 scans pending, all HOLD/NO-GO retained.
