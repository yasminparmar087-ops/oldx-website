# BAJUTO Step05 — Consolidated four-role SOURCE execution receipt

2026-11-29 IST. Starting remote review HEAD: 8c9f3bbd90fec3ee06d08da1decb2ee6b0c29fb2. Final review commit is recorded in Issue #17 and the Codex result (a commit cannot embed its own SHA). This implements the complete consolidated task; it is not Step05 hosted acceptance.

## Proven defects and completed repairs

1. Shared server previously admitted Product dispatch for ready=true without an isBound function, despite health remaining OFF. Health and dispatch now share a strict literal-true binding predicate; absent/throwing/nonboolean proof fails closed. Valid bound dispatch remains intact and >32768-byte input is rejected before dispatch. No authentication proof is invented.
2. Shutdown previously cleared its deadline before awaiting runtime.close; rejection/hang was not safely bounded. HTTP and runtime teardown now share a 4500ms deadline and privacy-safe failure, with nonzero process termination on UNKNOWN. The NEW candidate stop allowance is6s (older frozen3s commands remain untouched).
3. Historical graph/count87/84 checks did not establish actual final-image Node resolution. All four Dockerfiles now COPY three shared build-check modules and their role closure metadata, retain exact pinned builder/base, USER65532:65532 and SIGTERM, explicitly set OLDX_H2AH_ENABLED=false, and execute the actual Node24 import/production-tree check as nonroot with build-step network=none. Static COPY inputs91, source closure84 per role. Dockerfile-specific allowlists include the new exact files. Existing84-file closure lists and exact dependency/lock versions remain correct and unchanged.
4. New native V8 linker inventory covers relative static/side-effect/re-export imports and statically recoverable dynamic imports; aggregates missing files, exact-case failures, missing exports, computed-import uncertainty, COPY destination/owner/mode, context excludes, image configuration, immutable package-lock sources and role dependency drift across all four roles. Exact hashes bind the role-gated SDK call paths; no SDK dependencies are silently added to Gateway/Reader. Future context generator is exclusive, clean-review-source-only at CLI, emits actual per-file/context SHA provenance, and does not invoke any frozen builder.
5. Production-tree checks traverse required dependency/peer edges and validate installed locked versions and relevant export targets. Omitted optional/optional-peer subtrees are not falsely called missing. Node24 really linked Firebase Admin app/auth in Mediator; Backend additionally linked Firestore, Storage and google-auth-library. These are direct import checks; lazy/native execution, ADC and hosted Seller→Buyer behavior are NOT proven by importing SDKs.
6. One read-only classifier of the existing H2AW receipt/log is integrated into the future packet: pinned parent SHA, fixed root-only private input bounds, known failed role/exit/OOM/cleanup context, only exact allowlisted repo-public file or locked package root output. Runtime log is NOT independently hash-pinned by that parent; classifier explicitly reports this trust limitation. No private historical WSL evidence was read in this Codex run. Actual old missing specifier remains UNKNOWN.
7. New local candidate runner is default-OFF and imports no consumed operational runner. One fresh marker, clean exact source revision, exclusive new tags/contexts, local Unix Docker socket only, private isolated Docker auths={} (no inherited credential helpers/SDK/credentials), bounded output/time, exact image/ownership/isolation checks, durable primary failure before cleanup, independent main/probe/OOM/timeout/overflow categories, SIGTERM6s, exact stopped-owned-ID removal acknowledgement, cleanup UNKNOWN stops all. Ordinary known startup/build exits aggregate across roles without retry. No old image/tag/marker removal, scan, push, OAuth or Cloud command exists in this path. Candidate orchestration is SOURCE-ONLY; actual Docker behavior is still unverified.

## Actual NEW offline verification

Existing WSL OLDX-Ubuntu-24.04, existing Node24.22.3; no installation or Docker/SDK/scanner execution. Required dependency trees materialized once from existing npm cache with npm ci --offline --ignore-scripts --omit=dev --omit=optional --no-audit --no-fund --no-update-notifier, isolated prefix/cache config/logs. No registry request.

- node --experimental-vm-modules --test --test-reporter=tap scripts/step05-four-role-consolidated-repair.test.mjs — **21/21 PASS**, exit0,205.033s. OLDX_OFFLINE_DEPENDENCY_ROOT must point to the isolated per-role cached installation. Real prepared COPY destinations are exercised. Loopback-only child guard rejects outbound sockets/DNS/HTTP/fetch/subprocesses and credential reads. All four real entrypoints return health200 role/OFF, Product503, and SIGTERM exit0; valid bound dispatch and payload bounds covered in safety suite.
- node --experimental-vm-modules --test --test-reporter=tap scripts/step05-four-role-candidate-safety.test.mjs — **12/12 PASS**, exit0,2.394s before the separate new CLI case was added.
- node --experimental-vm-modules --test --test-reporter=tap --test-name-pattern='actual candidate CLI' scripts/step05-four-role-candidate-safety.test.mjs — **1/1 PASS**, exit0,1.826s on final candidate source; no execute flags or operations. Distinct safety cases13, not25.
- python3 -B scripts/step05_four_role_retained_guards_test.py — **4/4 PASS**, exit0,.013s: all-four-role missing/wrong child proof rejection; invalid/expired DB rejection; v6 schema/hash/age/no-update/180s policy preserved through actual frozen pure helpers and synthetic files only. No live DB status or old runner import.
- node --experimental-vm-modules scripts/step05-four-role-source-audit.mjs — **all4 PASS on Node24.22.3**, including final SIGTERM config assertion; actual imageRuntime=NOT_VERIFIED. Syntax and git diff --check PASS.

Total **38 distinct NEW cases**, no skipped/hidden failures in final evidence. Initial new harness failures were fixed: VM evaluation of string literals was nondeterministic (replaced with unevaluated conservative public-literal parsing); npm optional-peer reachability classification and loopback test DNS guard were corrected. An intermediate run overlapped addition of the third build-check COPY and therefore had mismatched temporary fixtures; the final frozen-source21/21 rerun resolves it. These were development iterations, not live attempts or repeated historical tests.

Private local output SHA256 (raw contents are not uploaded):

- four-role-stable-final.tap: `108a0e7a229ac8154ad7c43310b3fb723c4bddd5304353c54b8c3e64589e8de4`
- four-role-safety-final.tap: `fae99e4861297fe6da6470c7823bbd1ad105fd6ba13e32f285489d58136cfff4`
- four-role-safety-cli-final.tap: `0e222862f6589ba3aaefcfdf30cb08a835eaaa2f18c231e01a75845a0bcf48f3`
- four-role-retained-guards.txt: `6eddcf59f58db4dc20a377fa08cdf59f4d2d9ff005090481ec3b6afd9f86c580`

## Full four-role validation matrix

| Role | SOURCE_IMPORT / packages | IMAGE_CONTEXT | ACTUAL_IMAGE_STARTUP | OFF_HEALTH | SCAN_EVIDENCE | IMMUTABLE_PROOF | CLEANUP | NEXT_OWNER_ACTION |
|---|---|---|---|---|---|---|---|---|
| Mediator | PASS84 / SDK2 / installed63 | PASS91 inputs | New NOT_RUN; old FAILED exit1 | SOURCE_ONLY PASS200/OFF +503 | Old57/18HIGH/0Critical preserved; new NOT_RUN | Old H2AU COMPLETE; new NOT_CREATED | Source child exit0; old REMOVED; candidate NOT_RUN | One new local candidate + smoke |
| Gateway | PASS84 / SDK0 / installed0 | PASS91 inputs | New NOT_RUN | SOURCE_ONLY PASS200/OFF +503 | NOT_RUN | Old H2AU COMPLETE; new NOT_CREATED | Source child exit0; candidate NOT_RUN | Same consolidated packet |
| Backend | PASS84 / SDK5 / installed178 | PASS91 inputs | New NOT_RUN | SOURCE_ONLY PASS200/OFF +503 | NOT_RUN | Old H2AU COMPLETE; new NOT_CREATED | Source child exit0; candidate NOT_RUN | Same consolidated packet |
| Reader | PASS84 / SDK0 / installed0 | PASS91 inputs | New NOT_RUN | SOURCE_ONLY PASS200/OFF +503 | NOT_RUN | Old H2AU COMPLETE; new NOT_CREATED | Source child exit0; candidate NOT_RUN | Same consolidated packet |

Node24 tests ran as local WSL processes, not UID65532 containers: do not infer container read-only/cgroup/nonroot isolation, glibc/native compatibility, full ADC, real hosted IAM/controller/KMS/Firestore behavior or Seller→Buyer acceptance. Docker configuration assertions and pure negative fixtures are SOURCE_ONLY evidence. Exact historic main missing module stays UNKNOWN. No package upgrade or speculative fix to an unproven missing file was made.

## ONE future owner approval packet — minimum genuine stages

**A (the single NEXT approval, not authorized/executed now):** freeze the final review SHA in Issue17; permit one new local Linux/AMD64 candidate build and one OFF-only smoke per changed role (all4 because shared server/build inputs changed), plus source GitHub read/clone and public pinned-base/locked-npm reads if needed. Use the existing local WSL/Node/Docker only. At most20min per build (4=80min upper build allowance), bounded runtime commands, one fresh consumed marker; no retries. Isolated Docker client has no auth/credential helpers. Build cache can be used; --pull=false does NOT guarantee BuildKit never contacts a registry, so those anonymous public reads require this explicit approval. No private registry push, scan, SDK auth, Cloud/IAM/Firebase/billing/deploy or CVE acceptance.

Admission floor **24GiB free on BOTH evidence and Docker data filesystems**: conservative planning allowance8GiB builder/cache +2GiB dependency stages +6GiB four candidate images +1GiB contexts/logs/temp +7GiB headroom. This is an estimate, not a measured peak or hard storage cap; actual base/cache/layer accounting remains unverified. **9.6GiB is insufficient: STOP.** No Grype DB/SBOM/OCI export is included or authorized in A. Never prune unrelated files/images; retain candidates/private evidence. Disk/identity/ownership ambiguity, build timeout/overflow or unknown cleanup STOP without retry. A killed Docker client does not prove daemon work was cancelled; preserve evidence and STOP. Local compute/download/storage only; no additional Cloud charges incurred now.

**B (separate digest-specific approval AFTER A passes, cannot be safely pre-authorized for unknown digests):** inspect real candidate IDs/provenance and permission/storage/cost limits, then prepare one new-image publication/proof/SBOM/full-image Grype/immutable OFF-acceptance batch for only these changed digests. It does not exist as an enabled path in A. Require new persistent index/child/config identities; old H2AU proofs and old Mediator scan apply only to their old digests. NEVER rescan the historical Mediator image; a genuinely new Mediator image requires its own evidence. Preserve frozen identity bind, offline DB v6/age/hash/path/no-update/180s rules. No new risk acceptance.

Hosted private staging/IAM/controller/key configuration and Seller→Buyer e2e are a later distinct owner gate after image/security evidence; production always OFF. Step05 ACTIVE; G2/G4/G8/security/hosted HOLD, 15-step sequence preserved.

## ONE future WSL command (A only; DO NOT RUN before owner approval)

Runner LF SHA256: **06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61**. The final Issue17 comment supplies this SAME command with the actual final commit SHA substituted; the placeholder here avoids an impossible self-referential Git commit hash. Fresh private clone only; never reset an owner checkout. Clone or head/hash mismatch STOP before runner.

~~~bash
APPROVED_SHA='<VERIFIED_FINAL_REVIEW_SHA_FROM_ISSUE_17>'; work=$(mktemp -d /root/oldx-four-role-source-XXXXXXXX) && git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 1 https://github.com/yasminparmar087-ops/oldx-website.git "$work" && cd "$work" && test "$(git rev-parse HEAD)" = "$APPROVED_SHA" && printf '%s  %s\n' '06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61' 'scripts/step05-four-role-candidate-once.mjs' | sha256sum -c - && /root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules 'scripts/step05-four-role-candidate-once.mjs' --execute-local-candidates-once --approve-pinned-base-and-locked-npm-reads --expected-revision "$APPROVED_SHA"
~~~

No candidate build/push/scan/runtime was executed here. The script is a future controlled path, not proof it has passed Docker acceptance. No extra H2AX/H2AY diagnostic operation is created.


## A2 source checkpoint — 29 Nov 2026

See [actual A2 source receipt](OLDX_STEP05_STAGE_A2_SOURCE_CORRECTION_RECEIPT_2026-11-29.md):35 NEW distinct offline cases have passing evidence, four-role actual Node24 UID65532 checker PASS; old Stage A consumed/all4 builds FAILED. Package-validator and diagnostic defects fixed without base/lock/version changes. Exact common old build cause remains UNKNOWN; A2 builds hard-blocked, ONE next read-only structured4-receipt classification only. Never rerun the historical future Stage A command above or infer image/security PASS. Production OFF; security HOLD.
