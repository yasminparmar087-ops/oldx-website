# BAJUTO Step05 — Owner A2 read-only classification COMPLETE, old Stage A structured cause unrecoverable; single guarded canary next

Date: 2026-11-29 ~22:41 IST. Actual owner WSL root screenshot. Commit source `eb928a39df6037c9c95a6d3612ac8beb9e6b26d6`; approved read-only inspection checkpoint `c6a98d4607601add795b3bd3023cbc5b6488542b`.

## Exact owner-visible outcome

- Fresh GitHub clone succeeded into separate `/root/oldx-stage-a2-source-...`; approved ancestry and non-code-drift check passed. The two scripts displayed `sha256sum -c: OK`.
- `/root/oldx-tools/node-v24.22.3-linux-x64/bin/node scripts/step05-four-role-stage-a2-once.mjs --inspect-existing-stage-a-read-only` completed in read-only mode; `summaryVerified:true`.
- All four `matrix` entries `mediator`, `gateway`, `backend`, `reader` were identical: `classification:"STRUCTURED_GATE_REPORT_NOT_RETAINED"`, `node:null`, `codes:[]`. Report trust explicitly `PARENT_SHA_PINNED; BUILD_RECEIPTS_LOCAL_NOT_INDEPENDENTLY_PINNED`; `readOnly:true`.
- The report checksum printed in the screenshot is a new local report hash, **not** a cryptographic proof of each historic receipt or validation of a corrected image.
- NO new Docker build/image/run/scan or Cloud/registry operation; A2 execution remains **hard-OFF** with `A2_EXECUTION_RELEASED=false`. Old Stage A previously consumed with 4 build exit1, no candidate images. Do not rerun Stage A and do not erase old markers/receipts.

## Strict causal conclusion

Historical old `--quiet` Docker build output does **not** retain an interpretable structured Node import-gate report, even though generic BuildKit/import-keyword hints appeared. Therefore exact shared build failure, including pinned in-image Node minor, is **UNKNOWN**; old receipt data cannot supply the missing information. This is not evidence that the new source code passes a built-image check. Source-only 35 new focused tests PASS on local Node24.22.3 and verified packaged fixture, but actual built pinned image remains unverified. Do not claim package-validator fixes solved the prior failure. No further stale receipt scans will recover deleted/never-captured structured output; stop diagnostic loop.

## FASTEST SAFE next: one consolidated source-only canary decision, then one NEW explicit approval

Within **one Codex source-only engineering item** on `security-hardening-review`:
1. Read AGENTS, latest handoff, Stage A/A2 canonical source receipts, this checkpoint, Issue #17. Preserve source SHA and all old attempts. Diagnose without claims from missing historical data.
2. Build a **distinct, fail-closed, default-OFF one-shot Stage A2C canary source** (new namespace) or responsibly revise existing *new* A2 prepared code with explicit owner-gated release. No old marker deletion or fresh build now. The canary must perform **a fixed read-only preflight** for source/provenance/proofs, actual pinned base Node minor and 24GiB physical D: capacity (if runnable inside source-only test), with bounded no-credential public base cache/metadata; never weaken Node24>=12 requirement. Exact existing local base identity and status must be verified, else STOP.
3. **One** new local Mediator candidate image build FIRST with `--progress=plain` bounded PRIVATE complete logs and a category+stage extractor. If that build fails, STOP immediately and capture an exact safe code plus Node numeric version / Dockerfile step; do NOT consume/waste three additional role builds. Never print arbitrary paths, logs, credentials, hosts, package names or error text. If Mediator build+image config+OFF 200/503, nonroot network-none readonly SIGTERM+cleanup PASS, *then and only then* permit Gateway/Backend/Reader builds and OFF tests **under the same single owner-approved bounded workflow**, each stop-on-failure and owned cleanup. Justification: exact old cause unavailable; one new canary is the minimum true operational evidence.
4. Maintain four-role strict source+Docker closure, pinned anonymous public base/locked npm downloads, existing ~/root/WSL D-backed ext4, Docker identity/storage preflight, old Mediator 57 historical scan not repeated, hard OFF, no Grype/SBOM, no registry push, no Cloud/production, no automatic retry. If changing an image, old H2AU proofs do not certify it.
5. Only **new/changed** offline safety tests for: first-role hard STOP, privacy-safe plain-log parser producing actionable categories, invalid Node minor/provenance, successful Mediator leading to remaining three, failures/cleanup/one-shot markers, source hash, D: backing storage guard. No new live build during source-only Codex.
6. Push new source/receipt/AGENTS/Handoff/Issue #17 and verified SHA. Return **ONE** separately approvable, immutable SHA-checked WSL owner command for the new single canary+conditional batch; do not automatically release based on owner's previous read-only approval. If risk cannot be safely contained to one command, return smallest explicit split and why.

**Do NOT** ask owner for repeated read-only old logs or start blocked A2 existing script via toggling `A2_EXECUTION_RELEASED` without explaining, validating and taking new express consent. Once canary failure evidence is available, diagnose that specific, privacy-safe first failure; if canary PASS, continue other roles as guarded. No promise of full success from 35 source-only PASS cases.

Step05 ACTIVE; security/G2/G4/G8/hosted HOLD; production OFF/NO-GO. This checkpoint records completed read-only diagnostic, not fresh permission for builds.


## Distinct A2C SOURCE checkpoint — 29 Nov 2026

Owner readonly classification is COMPLETE; do not repeat stale receipts or toggle A2. See [A2C actual source receipt](OLDX_STEP05_STAGE_A2C_CANARY_SOURCE_RECEIPT_2026-11-29.md):36 NEW offline cases PASS, distinct default-OFF canary+conditional3 runner, all preflight before build and complete Mediator cleanup before later role release. No canary/Cloud/registry/scan executed. ONE next full A2C owner packet/command only; actual cached Node/base/storage/runtime inputs remain unverified. Production OFF/security HOLD.
