# BAJUTO Step05 — Stage A2 consolidated SOURCE correction receipt

2026-11-29 IST. Starting remote review HEAD5d3f037a6ce68bed2fb0954103f63abed3d885f5. Final SHA is in Issue17/current Codex result (not self-embedded). Source-only engineering complete for identified defects; actual shared Stage A cause remains BLOCKED.

## Actual baseline and causal limits

Owner verified parent summary SHA123a70082077ceda4ee37b4c02f2333e7d62dd311b283f6d5f1317d345fb181c for source e1df69f822f98b45666628a6c1a13ed3e33a5e21. All four builds exit1, timedOut=false, overflow=false, candidates NOT_BUILT; no runtime, scan, publish or new immutable proof. Generic BUILDKIT_GENERIC/BUILD_IMPORT_GATE/BUILD_STEP_FAILED are keyword hints, not a first failing exception. Source dependency closure is not proof of the actual pinned base's Node version or built filesystem. No private Stage A receipt was read here.

## Proven defects, corrections and what they do NOT prove

| Proven source defect | Correction / proof | Relation to actual4 build failures |
|---|---|---|
| Validator checked inactive Node conditional-export branches | Select ordered node/import/require/default conditions; real Node package resolution and validator agree on fixture | Possible package-specific cause only; NOT established in old image |
| Validator invented .js/index fallback for explicit ESM export target | Explicit export must name an existing exact file; retain legacy main fallback only for main | False PASS fixed; not observed old cause |
| Export-array fallback did not match Node | Skip invalid targets, select next valid mapping, fail closed if all invalid | NEW Node24-positive and negative fixture; not observed old cause |
| Corrupt/unreadable optional installed metadata treated as absent | Only ENOENT for non-required package may be absent; malformed JSON/access failure rejects | NEW failing reproduction corrected; not observed old cause |
| All checker exceptions collapsed to IMAGE_IMPORT_CHECK_INVALID | v2 report retains only hard-coded stage/reason and numeric Node version; Node24 major/minor>=12 unchanged | Confirmed loss of diagnostic information; underlying error not recoverable from generic hints |
| Bare-import audit root could differ from actual checker module root; copied provenance unverified by checker | Enforce same real image root and default-OFF, verify every closure source and role package/lock SHA before acceptance | Strengthens evidence, no speculative base change |
| Import check did not actively deny JS side effects or early process.exit(0) | Shared build guard denies JS network/listener/credential/write/subprocess/worker/timer/exit/log side effects and aggregates failures | NEW actual CLI negative fixtures, no claim historic source performed these effects |
| --quiet could hide build-step JSON needed for diagnosis | Distinct future A2 uses --progress=plain, bounded private capture and first-role failure STOP | Old output retention UNKNOWN; cannot recreate lost bytes |

All4 Dockerfiles and Dockerfile-specific excludes add only the shared guard COPY (inputs92, closure84 unchanged). USER65532:65532, exact builder/base pins, /app, network-none RUN, OFF, entrypoint and SIGTERM preserved. Package versions, package locks, application/business features, Firebase and image pins unchanged. No dependency addition to Gateway/Reader. Existing consumed Stage A runner blob0000d994a8b51b892eee6f2ec4650d38c0885a7b unchanged; all old Git evidence retained. Prior consolidated test source only replaces hardcoded COPY91 with exact87+BUILD_CHECKS.length+1; that old38-test set was NOT executed or re-certified.

The guard is defense against accidental trusted JS import effects, not an OS sandbox for arbitrary malicious/native code. Network-none/nonroot remain mandatory. Native/lazy/ADC/hosted call reachability is not proven by SDK import success.

## Actual NEW focused tests —35 distinct cases, no old suites

All under existing OLDX-Ubuntu-24.04 and existing Node24.22.3. No tool installation/npm install/Google Cloud SDK, credential, Docker, scan, registry or Cloud operation. Exact isolated cached production trees from previous source task reused, copied into fresh synthetic image roots; source CLI child drops GID/UID65532 before loading the actual checker. Test root is a native temporary Linux directory; it is not a Docker image/cgroup test.

- node --test --test-reporter=tap scripts/step05-stage-a2-package-exports.test.mjs: final5/5 PASS, exit0,.434s. First3 tests failed against old validator (0/3), new array reproduction also failed before correction; final fixtures compare actual Node import results, not just expected strings.
- node --experimental-vm-modules --test --test-reporter=tap scripts/step05-stage-a2-import-path.test.mjs: first10 new negative/policy/provenance cases PASS. Four real nonroot CLI checks themselves succeeded, but test's Dockerfile literal assertion failed because Windows checkout CRLF. Fixed only newline normalization in assertion.
- node --experimental-vm-modules --test --test-reporter=tap --test-name-pattern='actual Docker RUN CLI' scripts/step05-stage-a2-import-path.test.mjs: only those failed4 cases rerun,4/4 PASS, exit0,165.605s. Full COPY roots/SDK imports/Node24/UID65532 and exact Docker RUN checked. No Docker command despite test-name wording.
- node --test --test-reporter=tap --test-name-pattern='missing SDK import' scripts/step05-stage-a2-import-path.test.mjs: NEW1/1 PASS, exit0,.395s, aggregates both missing Firebase Admin SDK imports and missing locked package; no ambient repository dependency fallback. Distinct import-suite cases15.
- node --test --test-reporter=tap scripts/step05-stage-a2-receipt-safety.test.mjs:11/11 PASS, exit0,1.108s. Synthetic4-role log privacy, structured old/new/unknown/missing/ambiguous results, bounds, role mismatch, cold-boot hard-OFF.
- node --test --test-reporter=tap --test-name-pattern='A2 live path|actual A2|safe evidence checksum' scripts/step05-stage-a2-receipt-safety.test.mjs:3/3 PASS, exit0,.853s after checksum import wiring; only1 additional distinct case,2 affected cold-boot cases. Safety total13 after the additional safe-causal-code case.
- node --test --test-reporter=tap scripts/step05-stage-a2-final-production-tree.test.mjs:2/2 PASS, exit0,8.069s, OLDX_OFFLINE_DEPENDENCY_ROOT points to existing isolated cached trees. This checks the final export-array correction on actual63/178-package production trees, after earlier4 role CLI passes; no repeated SDK imports.

- node --test --test-reporter=tap --test-name-pattern='safe causal stop|A2 live path|actual A2' scripts/step05-stage-a2-receipt-safety.test.mjs: final3/3 PASS, exit0;1 NEW distinct causal-stop case +2 affected cold-boot checks. Known classifier validation errors retain fixed .code; malformed private JSON becomes STAGE_A_INPUT_JSON_INVALID, no private exception text.

Distinct total15+5+13+2=35. Negative side effects cover network, listener, credential read, early exit, timer and private logging. Other cases aggregate multiple missing imports/named export mismatch, OFF enforcement, hashes, missing SDK, wrong Node policy, malformed metadata and invalid exports. Syntax/git diff --check PASS. Final test output SHA256 (raw private paths/outputs NOT uploaded):

- a2-negative-before.tap: `e491bf118be5c1637b18e24bb0b7da35fd8d320be78217263121ce521b07cfb0`
- a2-array-before.tap: `e684591b3fdeb45c3c4b1957985626f37f7a852c88c3c4ce66e8632daca8ec32`
- a2-package-final.tap: `27cd3f3a241f5b7fbd6c96d7ade875117de0000bbc92bf3ddf5f5462587f3cf0`
- a2-import-first.tap: `2390eb79df38843be48ab47a6586ebb9ed3b15b2e2f2bea287976970742dbd29`
- a2-four-role-final.tap: `90ce781f950135f9e672b387704a4ac8776a3e579713514b19bdd94142e5937a`
- a2-missing-sdk.tap: `36335a05e25d02646f30dd456ac123f40fdf5bb394d095de6e9f70b0659e77ee`
- a2-receipts-safety.tap: `d7edaeb546a35ba03bfc9f0ac0a41442bbdd16c83d07f252fe15ef20172f451e`
- a2-final-coldboot.tap: `d37beb103aadc56ddfc9a8053c2001a9ed1c6badfc26408e49d3ae6be58f4206`
- a2-final-tree.tap: `24403eb66e3d134c65ec032729cb52d9ab6a14995463621e06518b49bc9c4756`

Additional final output SHA256: a2-causal-stop-final.tap `88bbf44827568faf7539bd81b89a5743aa0b6da677016ad435e10fa6ed09b610`

## Four-role matrix

|Role|Actual new source CLI Node24.22.3 UID65532|SDK / installed packages|COPY and exact RUN|Actual image build / OFF runtime|Historic evidence|
|---|---|---|---|---|---|
|Mediator|PASS84 source imports|2 /63 PASS|PASS92 / network-none + nonroot|Stage A FAILED; A2 NOT_RUN|Old57 findings/18HIGH/0Critical scan preserved|
|Gateway|PASS84|0 /0 PASS|PASS92|Stage A FAILED; A2 NOT_RUN|Old H2AU proof preserved|
|Backend|PASS84|5 /178 PASS|PASS92|Stage A FAILED; A2 NOT_RUN|Old H2AU proof preserved|
|Reader|PASS84|0 /0 PASS|PASS92|Stage A FAILED; A2 NOT_RUN|Old H2AU proof preserved|

All4 old H2AU proofs remain valid only for old images. New candidate digests/provenance/SBOM/Grype/image OFF health remain NOT_CREATED/NOT_RUN. Old source health200/OFF/Product503/SIGTERM source evidence remains historical and was NOT repeated here; no new image health claim. Source guards do not establish runtime Node minor inside the pinned base. Gateway/Reader have empty dependencies: package-export repairs alone cannot explain their old failures.

## ONE next owner packet: Stage A2 read-only preflight ONLY

Approve ONE root-only offline classification of existing four private Stage A build receipts, plus a fresh GitHub source clone/read bootstrap. No Docker/SDK/registry/Grype/Cloud, no old command retry, no marker/evidence mutation, no runtime/build operation. Fixed old marker determines only fixed private evidence directory using strict24-hex attempt; exact source/scope/parent SHA/outcome/role states/modes/bounds verified. Only allowlisted categories, counts and bounded numeric Node version may leave; never messages/paths/module names/tokens/flags/hosts. Parent summary is cryptographically pinned; individual build receipts have no independent historical hash anchors, explicitly reported. Missing structured JSON -> STRUCTURED_GATE_REPORT_NOT_RETAINED; old generic catch -> EXACT_REASON_LOST_BY_OLD_CATCH; both remain BLOCKED.

**A2_EXECUTION_RELEASED=false** is intentional: even all execute flags STOP before private reads, Docker, a fresh marker or any writes. Do not flip it based on owner consent alone or generic codes; source/evidence must actually establish and address the shared cause first. New runner declares distinct A2 marker/evidence namespaces, retains original safeguards and prepares plain bounded build diagnostics with STOP on first role failure. The build path has not run and is not approved as ready. This avoids another four failed builds.

ONE command below uses an exact approved review ancestor, verifies that any later branch changes are documentation-only for all runtime/tool paths, checks clean source and BOTH entry/helper hashes. No reset/switch/force-push; owner checkout untouched. Final Issue17 comment substitutes the actual final SHA.

~~~bash
APPROVED_SHA='<FINAL_VERIFIED_REVIEW_SHA_FROM_ISSUE_17>'; work=$(mktemp -d /root/oldx-stage-a2-source-XXXXXXXX) && git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work" && cd "$work" && git merge-base --is-ancestor "$APPROVED_SHA" HEAD && git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment && test -z "$(git status --porcelain)" && printf '%s  %s\n' 'd1b3fa9a2cce1c7afd8aa1645d33674b596b8cb127aec92113d30e9905d73bef' 'scripts/step05-four-role-stage-a2-once.mjs' 'fafd0e60ffb3766afe54841ad1f81a479023cb1a708f8761e42030c86b804f67' 'scripts/step05-stage-a-build-receipts.mjs' | sha256sum -c - && /root/oldx-tools/node-v24.22.3-linux-x64/bin/node 'scripts/step05-four-role-stage-a2-once.mjs' --inspect-existing-stage-a-read-only
~~~

A2 runner LF SHA256: d1b3fa9a2cce1c7afd8aa1645d33674b596b8cb127aec92113d30e9905d73bef

Classifier LF SHA256: fafd0e60ffb3766afe54841ad1f81a479023cb1a708f8761e42030c86b804f67

Current source work incurred no Cloud charges or paid operations. Read-only packet uses existing local tools/storage and GitHub source read only. Previous verified D:-backed WSL and60GiB physical free are historical observations, not rechecked. The disabled eventual build path retains24GiB admission floor and20min per-build bounds; no prune/migration/install/push/scan/deploy/risk acceptance authorized. If/when evidence establishes a safe correction, A2 builds require separate explicit owner consent; new image-specific proof/security evidence and later hosted Seller→Buyer acceptance remain distinct gates.

Step05 ACTIVE; security/G2/G4/G8/hosted HOLD; production OFF/NO-GO;15-step sequence preserved.


## Distinct A2C SOURCE checkpoint — 29 Nov 2026

Owner readonly classification is COMPLETE; do not repeat stale receipts or toggle A2. See [A2C actual source receipt](OLDX_STEP05_STAGE_A2C_CANARY_SOURCE_RECEIPT_2026-11-29.md):36 NEW offline cases PASS, distinct default-OFF canary+conditional3 runner, all preflight before build and complete Mediator cleanup before later role release. No canary/Cloud/registry/scan executed. ONE next full A2C owner packet/command only; actual cached Node/base/storage/runtime inputs remain unverified. Production OFF/security HOLD.
