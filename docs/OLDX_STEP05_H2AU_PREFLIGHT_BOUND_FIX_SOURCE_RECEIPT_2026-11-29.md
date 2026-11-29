# BAJUTO Step05 H2AU — typed historical snapshot bounds and private preflight failure receipt

> 29 Nov 2026 actual status: H2AU was owner-executed; four pinned manifests COMPLETE, then EXISTING_DB30s timeout before main runtime/scans. H2AU attempt CONSUMED: DO NOT repeat historical auth/GET/runtime command below. Read [H2AV retained-proof runtime-only packet](OLDX_STEP05_H2AV_RETAINED_PROOF_RUNTIME_SOURCE_RECEIPT_2026-11-29.md). Earlier source-only statements below are preserved historical evidence.

29 Nov 2026 IST; security-hardening-review ONLY.
Baseline `04bf5a1de8d2c2d06195d048efc7032c60d3f338`; source `52a61e8e372fc11d800260c23e649413c07aa48a`.
SOURCE IMPLEMENTED / DEFAULT OFF. NO live execution or renewed operational approval.
Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO;15-step sequence unchanged.

## Actual previous attempt — immutable starting evidence

Owner H2AT inspector screenshot / Issue17 comment7254595673: summary SHA256 `d168c8d6637a6abffa03eab3be7a482391fb59c420dd0613f969b84af0f45347`, PHASE=PREFLIGHT, failure H2AT_UNKNOWN_STOP, no auth-result, AUTH/READER/PROOFS/runtime/preflight-runtime markers absent, all four roles/proofs and handoff NOT_ATTEMPTED. H2AT is human-consumed despite marker absence; never rerun, relabel or clear its evidence. Exact exception/class/location of owner's FIRST failure was not recorded.

Read current AGENTS, Handoff, actual H2AT checkpoint/receipt/source, frozen H2AS/H2AR/AQ/AP/AO/AM chain and latest Issue17. No old command/test/SDK check/build/scan/registry/Cloud operation repeated. Owner dirty Handoff/.firebaserc preserved; isolated temporary source only.

## Proven concrete source fault; limits of diagnosis

H2AT runtime.history() returns a protected-file hash snapshot including old.HISTORIC, the historical Mediator Grype JSON. It reads/hashes that report through frozen H2AM read_private with its64MiB report limit. H2AT unchanged(ar,snapshots) then reopens EVERY snapshot with H2AR ar.private_read(path) whose default limit is8192bytes. H2AR raises its plain Stop on length>8192; that exception has no .code, so H2AT catches it as H2AT_UNKNOWN_STOP while phase is still PREFLIGHT, before auth marker/SDK.

The established decoded config alone is32372bytes (base64 JSON representation is larger); the accepted historical report cannot fit8192bytes. This is a **proven deterministic source bug** whenever execution reaches that recheck. NEW test01 reproduces the exact frozen8KiB read failure on a fabricated >32KiB historical-shaped57-finding report, then verifies the corrected bounded read/hash. No real private report was opened. Owner's historical FIRST exception remains UNKNOWN because an earlier failure could have occurred before this inevitable fault; do NOT call the exact owner callsite proven or infer OAuth/token failure.

## Minimal additive H2AU correction

- scripts/step05_h2au_owner_auth_proofs_off_once_20261129.py
  - Git blob faff95797a2b7f2618356f21840d89958526c6f0; SHA256 dfe1868fc549eb7036f1a8b18e181d3f4d60b30d1a2a7b2846cc100b24116ecf
- scripts/step05_h2au_recovery_runtime_once_20261129.py
  - Git blob baee01ad40a25fbb6fad48a97a90aeed8a8d0504; SHA256 5eee47f9c746122e4ae5c1b1114bab3eb695cdb026463eb9f99ef5cd774c1b58
- tests/integration/step05_h2au_preflight_new_test.py
  - Git blob 60d215a4b9e153614318085b48ef84afccbe768c; SHA256 2f9c693ffcb0d57851ed68065f4b4750d473894119c95e48531e79703ae3814b

Frozen H2AT and all older code/receipts/markers/image refs untouched. H2AU uses verified libraries, never old entrypoints. New source/preflight/auth/reader/proof/runtime namespaces; own exclusive preflight marker and0700/0600 evidence, file+parent-directory fsync, no overwrite/replay or symlink reset.

unchanged() now requires an explicit closed snapshot-limit map: historical report at its EXACT frozen path64MiB; H2AJ/H2AK/H2AN marker inputs32KiB; active config200bytes/default config16KiB; AP receipt4KiB; small history receipts/claims8KiB. Unknown path STOPs before opening. Same private file ownership/mode checks and exact expected SHA comparison; NO global helper limit changed, no arbitrary path or unbounded read. Config/receipt caps, audit/no-network/no-write/immutable-SQLite policy unchanged. Protect BOTH file-specific bound and crypto invariant; no report rescan.

Actual preflight core separated into run_preflight with real prepared bundle/context: real source copy/blob verification/import, inherited history, prior AP receipt, approved proposal/Owner scope, local directory/disk/native ELF metadata, source/bundle recheck, corrected historical snapshots and USER metadata. No new live SDK probe. Initial inherited Owner/SDK/history checks still apply before that core; source contracts unchanged.

Twelve hard-coded stage enums + thirteen hard-coded exception-kind enums. First failure raises H2AU_PREFLIGHT_STAGE_FAILURE with safe failureStage/failureType; receipt/console never include exception messages, .args, traceback, raw paths, arbitrary class names, SDK/credential data or arbitrary .code in PREFLIGHT. FILE_MISSING/PERMISSION_DENIED/MODULE_MISSING/IMPORT_FAILED/OS_ERROR/POLICY_DENIED etc distinguish next action without leaking private data. No catch-and-continue or audit relaxation. Safe console shows preflight stage/type, summary checksum and production status, avoiding another raw private-receipt inspection. PASS_BEFORE_AUTH appears only after all preflight checks pass.

Exact H2AT summary SHA+complete preauth-only semantics required; all seven old H2AT operation namespaces plus per-role files/auth-result must remain absent. Old H2AT summary is snapshotted and rechecked after auth, before four GETs and before runtime handoff. Inherited H2AS expiry/H2AR socket/AQ/AP/AM/AN/AJ guards retained. H2AU runtime differs from frozen AT ONLY by AU namespace and additional old AT replay barriers; test12 asserts exact source equality after that explicit delta. No Node24/nonroot/defaultOFF/health200/Product503/SIGTERM/OOM/ownership/cleanup/security gate weakened. Mediator57/18HIGH/0Critical scan remains NEVER RESCAN.

The separately gated future A supported USER auth, B four immutable proofs and C conditional OFF-runtime remain the previous bounded supported design: existing isolated native SDK594.0.1, one<=90s supported account command, no login/ADC/impersonation; quiet/no token output/file or HTTP logs/old-log pruning. SDK may make internal OAuth retries and cache/config-store writes ONLY under fresh consent. Then SDK-free guarded USER/Owner/expiry/schema/no-sidecars reader with bounded anonymous token IPC and successful exit0. <=4 fixed child GETs, raw SHA/OCI descriptor/historic-config proof + durable receipt rehash before any new runtime. New runtime: Mediator OFF runtime only, conditional <=3 new Grype scans + remaining runtime checks, existing local images/DB, no pulls/builds/updates/push. All four image refs and historical report/config pins unchanged.

## Actual NEW focused offline evidence

Tests ONLY step05_h2au_preflight_new_test.py; no old H2AT20/H2AS17 or other completed groups run. No real credentials/private evidence, installed SDK checks, registry, Docker, Grype, Cloud or CI executed.
1. `python3 -B -m unittest discover -s <isolated-source>/tests/integration -p step05_h2au_preflight_new_test.py -v`
   Initial8:7PASS/1 fixture ERROR, exit1,6.610s. Case06 redirected __file__ to a nonexistent fixture runner, causing its self-source read to fail before the intended missing-dependency stage. Fixed fixture to include source file; no guard/assertion weakened.
2. Actual core orchestration was tested directly after real bundle/import (rather than manually duplicating stage order); affected02 + corrected06 only:
   `python3 -B -m unittest step05_h2au_preflight_new_test.H2AU.test_02_real_bundle_import_and_all_core_preflight_stages_with_private_fixtures step05_h2au_preflight_new_test.H2AU.test_06_new_entry_missing_dependency_records_safe_first_failure_and_no_auth_without_broad_mocks -v`
   2/2PASS, exit0,1.038s.
3. NEW09 actual clean-Python missing runtime dependency import,10 actual core missing native file,11 small config cap retained:
   `python3 -B -m unittest step05_h2au_preflight_new_test.H2AU.test_09_real_clean_python_runtime_dependency_import_failure_is_enum_only step05_h2au_preflight_new_test.H2AU.test_10_actual_orchestrator_missing_native_tool_classifies_before_auth step05_h2au_preflight_new_test.H2AU.test_11_read_bound_fix_is_only_for_declared_historic_report_not_config_or_ar_receipts -v`
   3/3PASS, exit0,1.910s.
4. Safe console classification affected06 + NEW12 exact runtime delta:
   `python3 -B -m unittest step05_h2au_preflight_new_test.H2AU.test_06_new_entry_missing_dependency_records_safe_first_failure_and_no_auth_without_broad_mocks step05_h2au_preflight_new_test.H2AU.test_12_new_runtime_preserves_all_frozen_controls_except_namespace_and_at_replay_barriers -v`
   2/2PASS, exit0,0.515s.
5. NEW13 exclusive private marker/no overwrite/symlink reset:
   `python3 -B -m unittest step05_h2au_preflight_new_test.H2AU.test_13_exclusive_preflight_claim_is_private_no_overwrite_or_symlink_reset -v`
   1/1PASS, exit0,0.239s.
6. `bash -n h2au-future-owner-command.sh`: PASS exit0; command contents NOT executed.

**13 DISTINCT NEW cases have passing evidence via targeted runs; no claim of one final all13 run.** Actual source/import/history/check functions are NOT broad mocks. Fixtures route exact input paths/constants and synthetic SHA expectations for fabricated AM report/summary (explicitly NOT real cryptographic historical evidence); four immutable refs/proposal remain production values. Prior AT canonical-byte SHA test07 is UNPATCHED and matches the actual owner checksum. Real new entry missing-dependency case uses only an existing fake source file and missing source dependency, producing private first-failure enums BEFORE any config/auth. Test09 runs ordinary system Python importing exact runtime/helper sources with one missing fixture identity module, no SDK or runtime CLI. Toy ELF files are read ONLY, NEVER executed; synthetic credentials.db is metadata-only, no real cache or access token DB opened. Inherited auth/registry/runtime source contracts are preserved, not newly live-verified.

## Remaining blockers / ONE future owner packet

Proven8KiB bug is corrected and offline actual-core preflight passes, but owner's precise original first exception and actual H2AU local preflight result remain UNKNOWN. Installed SDK/config/cache state, old private byte/marker/current-file availability, native tool/DB/image state, post-auth freshness, registry permission/immutable proof bytes and OFF runtime/remaining3 scans remain UNVERIFIED. Any earlier missing/import/OS/policy problem will now STOP with safe stage/type. No promise the next command passes; do not repeat it if consumed.

ONE new owner approval packet must explicitly approve ALL THREE scopes for **H2AU**, not reuse consumed H2AT approval:
A.15 pinned public GitHub source downloads + new local private evidence/preflight claim + inherited readonly scope/history/SDK-source/native-file metadata checks; ONLY after preflight PASS one<=90s supported existing-Owner OAuth/cache load/refresh with isolated SDK token/config-store writes. No login/interactive fallback/ADC/IAM/billing/resource changes; OTP/browser/reauth or timeout => STOP without retry. SDK-internal OAuth retries may occur; not an exactly-one-HTTP guarantee or OS-level egress sandbox.
B. Only after successful supported auth and guarded fresh USER token validation, <=4 pinned Artifact Registry child GETs,<=2MiB total response, no retry/redirect/HEAD/layers/tags/pull/build/push. Raw digest/config proof and retained evidence required.
C. Only after ALL FOUR immutable proofs, one conditional OFF-only local runtime sequence: Mediator runtime/no rescan, then <=3 remaining scans/runtimes. >=4GiB evidence free space, existing GrypeDB/no updates, max4200s child/output64KiB, unchanged resource/health/SIGTERM/OOM/owned cleanup STOPs.

No operation authorized/executed in this source task. No new paid Cloud compute or resources; future local CPU/disk and existing registry metadata reads may be metered under existing pricing. No new usage-based service, billing setting, deployment, Firebase/KMS/IAM change or CVE acceptance. Preserve ALL old/partial evidence and one-shot markers; no automatic cleanup of unrelated data or retry. Step05 remains ACTIVE, all security/hosted HOLDs and production OFF/NO-GO.

ONE hash-verified WSL command, only AFTER explicit fresh H2AU A+B+C approval; paste in existing OLDX-Ubuntu-24.04 terminal (**NOT EXECUTED here**):

```bash
sudo bash <<'H2AU'
set -euo pipefail
test "$(id -u)" = 0
umask 077
for p in /root/.oldx-step05-h2au-source-preflight-once-20261129 /root/.oldx-step05-h2au-supported-owner-auth-once-20261129 /root/.oldx-step05-h2au-sdk-free-reader-once-20261129 /root/.oldx-step05-h2au-four-child-proofs-once-20261129 /root/oldx-h2au-recovery-20261129; do
  if test -e "$p" || test -L "$p"; then echo H2AU_STOP_EXISTING_ATTEMPT; exit 2; fi
done
task_dir=$(mktemp -d /root/oldx-h2au-source-XXXXXXXX)
while read -r revision blob path; do
  mkdir -p "$(dirname "$task_dir/$path")"
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 40 --max-redirs 0 --max-filesize 100000 --output "$task_dir/$path" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/$revision/$path"
  test "$(git hash-object "$task_dir/$path")" = "$blob"
done <<'PINS'
52a61e8e372fc11d800260c23e649413c07aa48a faff95797a2b7f2618356f21840d89958526c6f0 scripts/step05_h2au_owner_auth_proofs_off_once_20261129.py
52a61e8e372fc11d800260c23e649413c07aa48a baee01ad40a25fbb6fad48a97a90aeed8a8d0504 scripts/step05_h2au_recovery_runtime_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 3a3673063ab54f14311eccf2d17fc7e69ba0733f scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 80c0544ce4a2ef835fea6f82b63ff654ed3c45be scripts/step05_h2at_recovery_runtime_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 e62a557ab837cc7edd56e0d5dd6bc2818e8d91c6 scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 ff0d90b05a5143e9ad20f1877af6e33cbd17dddd scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163 scripts/step05_h2ap_cached_owner_token.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 5e000710968971fe27820162a0120b7476fac38d scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 23c4fd5edf35799522361b69d1dc9d04a0be8e39 scripts/step05_h2aq_corrected_runtime_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 cfbb37d59603dd6cab1abe44a266380f4df00aa6 scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 5db17708caad89f0c49502eb343c71f3120b1260 scripts/step05_h2ao_selective_continuation_once_20261129.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 b7f7eb42ba4a72fb6959ca06e52cff55b3b30ae5 scripts/step05_h2ao_oci_identity.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 b9b57daa9a5b5f0304afc9cfc758630793454c07 scripts/step05_h2am_acceptance_support.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 3adfb06ca66d6175f089ea797df21ca767779cca scripts/step05_h2am_selective_acceptance_once_20261128.py
04bf5a1de8d2c2d06195d048efc7032c60d3f338 c1cfcfa2f224e9a47dd6e896730c73e927b9b483 deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json
PINS
/usr/bin/python3 -I -B "$task_dir/scripts/step05_h2au_owner_auth_proofs_off_once_20261129.py" \
  --owner-approved-h2au-user-auth-cache-write-once \
  --owner-approved-h2au-four-pinned-gets-once \
  --owner-approved-h2au-conditional-off-runtime-once
H2AU
```
