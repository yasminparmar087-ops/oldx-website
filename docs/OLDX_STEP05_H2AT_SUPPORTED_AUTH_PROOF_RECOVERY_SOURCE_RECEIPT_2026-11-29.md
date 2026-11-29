# BAJUTO Step05 H2AT — supported auth / guarded reader / four proofs / OFF runtime

> 29 Nov 2026 status update: H2AT was owner-executed and stopped in PREFLIGHT/H2AT_UNKNOWN_STOP before auth/proofs/runtime; its attempt is consumed. DO NOT run the historical command below. Read [H2AU bounded source fix and NEW approval packet](OLDX_STEP05_H2AU_PREFLIGHT_BOUND_FIX_SOURCE_RECEIPT_2026-11-29.md). Earlier source-only statements below are historical evidence, preserved unchanged.

29 Nov 2026 IST. Branch security-hardening-review ONLY.
Baseline `c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf`; source `9f315cbef18d809ecf95a63fd5e1755095f330ce`.
SOURCE IMPLEMENTED / DEFAULT OFF. NO operational execution or fresh operational approval assumed.
Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO; original 15-step sequence preserved.

## Actual starting evidence and inspected references

Owner H2AS screenshot/checkpoint and Issue17 comment7254263904: CACHE_EXPIRED_OR_INSUFFICIENT; receipt SHA256 `95dff1c8844ad758d8bc4b085f8ea91e6d7e1477ea447b2cfc45055eafaeeb56`. This could mean expired, insufficient lifetime OR unsupported/malformed expiry; exact cause remains UNKNOWN. Never rerun H2AS or remove its markers. Earlier H2AR socket.__new__ DENIED, exact callsite UNKNOWN. Four OCI proof GETs/runtime still unattempted. Historical Mediator scan57 findings/18HIGH/0Critical is immutable, NEVER rescan.

Read AGENTS, latest Handoff, H2AS actual checkpoint/source/receipt, H2AR/H2AQ/H2AP/H2AO frozen code, H2AJ actual four-image proof and latest Issue17. Owner dirty Handoff and untracked .firebaserc untouched; isolated temporary source directory only, no reset/pull/force-push/main changes.

Passive installed SDK594.0.1 source text ONLY inspected; no SDK interpreter/launcher/import, cache/config/credential database or real auth operation executed. Two initial guessed source paths were absent (ordinary Python file reads); no SDK operation was retried. Minimal source inspection established:
- gcloud.py SHA256 `c8acc602cebef4ca64ecfdb4f531718dd2dce85a86c735a52530f9555eb02962`.
- surface/auth/print_access_token.py SHA256 `22e43b3414f939ad40656e53a105fa898b0e450fdf31adf303f978932633265d`: specified account, supported LoadCredentialsWithScopes, formatter can suppress output. Login is a different command.
- command_lib/auth/auth_util.py SHA256 `f9991b16c3207c4765f3cac9bd4dfbccb743820e793f53b68bc14fe74cbf7418`: default scopes allow normal cache refresh; custom scopes may avoid normal token caching, so NONE requested.
- core/log.py SHA256 `ae445dcba7e46c2f6d5952a3268d308558cf706a5b43cb9db51e6ef757009002` and properties/sections/core.py SHA256 `b39130b9a18b53d2b85ffc78af5902ce4974dc34e646546d9de9109b6f68a64c`: disable_file_logging alone still performs old-log cleanup. H2AT additionally sets max_log_days=0 to prevent that cleanup; log_http=false, no output/file logging, no telemetry/update/metadata fallback.
- Existing H2AS store/creds version/hash contracts retained.
Official supported account command reference: [Google Cloud gcloud auth print-access-token](https://docs.cloud.google.com/sdk/gcloud/reference/auth/print-access-token). That command is an access-token command, not proof of remote permissions or a guaranteed forced refresh.

## Exact additive changes

- scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py
  - Git blob 3a3673063ab54f14311eccf2d17fc7e69ba0733f; SHA256 996e1b6d9cb211784dd894a235b5b862445c3db0ba27a851b6d40fbcd49ceb20
- scripts/step05_h2at_recovery_runtime_once_20261129.py
  - Git blob 80c0544ce4a2ef835fea6f82b63ff654ed3c45be; SHA256 f666a2a2ceedcffaa56975baaf3ad29597dadde74e5ef21e9811104f3f60103b
- tests/integration/step05_h2at_recovery_new_test.py
  - Git blob a123a8b1c6c534cbbb4aa93992de32fb3ed6d86f; SHA256 cb3f324d75013a35051277a4b82da7ea2a36df0f40728c736c848ee1ba6199f8

Existing H2AR/AS/AQ/AP/AO/AM/AN/AJ source, markers, ledgers, reports, image pins and application/Dockerfiles remain unchanged. H2AT imports old functions ONLY as verified libraries, never old CLI/main. Frozen bundle verifies all immutable Git blobs; NO SDK code loading in the reader. New H2AT namespaces never alias or delete consumed attempts.

### Auth and guarded-reader separation

All THREE new approval flags mandatory before source/credential access. Existing WSL/root/native ELF, private isolated Owner/default/oldx-staging configuration only. Exact metadata-only readonly USER association checked before SDK is permitted to refresh any identity; unknown auth/proxy/endpoint/certificate configuration overrides STOP. Pre-auth metadata uses immutable query-only SQLite with the existing strict schema/SQL authorizer, does not read access_tokens.db or token/secret values into Python.

Prerequisites bind exact consumed H2AS expiry receipt and parent/child source/attempt IDs, H2AR denial receipt/markers and original no-role AQ failure; preserve all old files by snapshots. Old H2AM exact64 SHA, imported historical scan, H2AN local image evidence and H2AJ proposal/history remain mandatory. Source/protected config drift STOPs before auth. Existing Docker/Grype native files/DB and >=4GiB local evidence space required WITHOUT executing them.

ONE future supported SDK command through the existing bundled native Python and gcloud.py, explicit existing Owner account/project/config, --quiet --format=none --verbosity=none. stdin/stdout/stderr DEVNULL, clean allowlisted environment, no secret in argv/env/logs/history/receipt. No login/force/custom scopes/ADC/impersonation/token-file flags. Its NORMAL Google OAuth refresh/revalidation network and isolated SDK cache/config-store writes require explicit approval; this stage is intentionally different from the readonly audited child. One CLI invocation <=90s, own process group killed/reaped on timeout, no orchestration retry. It MAY perform SDK-internal HTTP retries; this is NOT a claim of exactly one OAuth HTTP transaction or an OS-level egress/write sandbox. No project/resource/IAM APIs are requested by H2AT. SDK may reuse an already-valid cache; success is NOT a forced-refresh guarantee. Failure/reauth/OTP/browser requirement STOPs; no automatic login or credential collection in ChatGPT.

Then a NEW exclusive SDK-free reader child, ordinary isolated system Python, parent+auth-result+source binding, same frozen no-network/no-write/immutable-SQLite guard and terminal denial latch. Exact USER/Owner/schema/source checks, reject any WAL/SHM/journal, metadata before/after, original UTC expiry180..3700 seconds, no raw client/refresh secret returned. Raw access token goes only through bounded anonymous pipe to parent RAM; all stdout/stderr discarded. No token is printed, hashed, persisted or exported through public CLI. Unknown/missing/expired/unsupported/guard failure STOPs before proof GETs. Parent rechecks packet schema, age<=10s; each GET start bounded to <=130s after validation and <=120s workflow age, well inside the minimum180s lifetime. Child closes/reaps; terminal guard never relaxed.

This remains trusted local SDK-cache account association; it is NOT independent remote Google principal introspection or hosted IAM proof. A successful supported Google auth command and strict local association do not imply Artifact Registry authorization. Root compromise/racing malicious root is outside this local source guarantee; CPython audit is not an OS sandbox.

### Fresh proof and runtime boundaries

Fresh exclusive H2AT auth/reader/proof/runtime namespaces, not old H2AQ reruns. All13 bootstrap source files immutable/hash verified. Exact unchanged four linux/amd64 child refs:
- Mediator 01b5d063a7836e736dda0d0f7fc32a2a78ee39bcee64d3ef3ccc22de10e6cfbe
- Gateway 921fbf4ff71b918c479e4a786868368640a494c16da08e54192f25e14dc1ec4d
- Backend 01ae540aa88ad0e3a6888994dd41b6b02b9d934a7a1d2e455f44b194f033b941
- Reader 822e2592b1010bfa94a1fe5bc75003712485abae0369f5252ece3863723eb077

At most ONE GET per role, no retry/redirect/layers/HEAD/tag/pull/build/push; fixed URLs, TLS,512KiB body each,10s socket/20s body deadline. Request failure/auth/network ambiguity, wrong raw hash/ref/media/config/header, persistence failure or source/protected evidence drift stops later roles/runtime. Private durable attempted/complete/failed receipts retained. Raw SHA and OCI child->config proof, exact historic Mediator report hash/base64 config digest+32372byte descriptor, independent rehash ALL FOUR and separately approved handoff remain unchanged. No token in source bundle/runtime child environment; parent drops token packet after acquisition.

H2AT runtime is precise additive H2AQ namespace change + old AQ replay barriers + TWO label corrections: original AQ docker run emitted oldx.h2am.attempt/role but inspect required oldx.h2aq.runtime.attempt/role. New AT emits and checks oldx.h2at.runtime.attempt/role consistently. Frozen AQ remains unchanged; new test12 reverses/normalizes only these differences and asserts exact remaining source equality. No blind bypass of container ownership checks.

Only after ALL proofs and explicit runtime approval: ONE Mediator OFF-runtime (historical57 scan imported, NEVER rescanned); then conditional ONE scan/runtime each Gateway/Backend/Reader. Same Node24/linux-amd64/nonroot65532/read-only/networknone/caps/resource bounds/health200/Product503/SIGTERM/OOM/durable failure/exact-owned cleanup gates. Existing DB only, no DB download/update/pull. Child cap4200s/output64KiB; exit0 alone insufficient: independently rehash summary, exact scope/all4 COMPLETE plus OFF outcome required. Any unknown cleanup/scan identity/runtime fails closed; partial evidence retained, no automatic retry.

## Actual NEW focused offline evidence

Only new file step05_h2at_recovery_new_test.py; no old tests/probes/builds/scans executed.
1. `python3 -B -m unittest discover -s <isolated-source>/tests/integration -p step05_h2at_recovery_new_test.py -v`
   15/15 PASS, exit0,10.381s.
2. `python3 -B -m unittest step05_h2at_recovery_new_test.H2AT.test_16_after_supported_auth_new_reader_validates_fresh_user_in_ram_only step05_h2at_recovery_new_test.H2AT.test_17_after_supported_auth_expired_cache_stops_before_manifest_and_never_sends_token -v`
   2/2 PASS, exit0,0.970s.
3. Added pre-auth USER metadata gate; only affected test15 plus NEW test18:
   `python3 -B -m unittest step05_h2at_recovery_new_test.H2AT.test_15_full_orchestrator_auth_failure_preserves_receipt_and_never_reads_token step05_h2at_recovery_new_test.H2AT.test_18_preauth_metadata_requires_user_owner_without_touching_expired_token_database -v`
   2/2 PASS, exit0,0.817s.
4. New final-launch bundle recheck:
   `python3 -B -m unittest step05_h2at_recovery_new_test.H2AT.test_19_runtime_launch_is_new_source_tokenless_no_optional_get_and_does_not_trust_exit_zero_alone -v`
   1/1 PASS, exit0,0.285s.
5. Reader completion gate added; only NEW case20:\n   `python3 -B -m unittest step05_h2at_recovery_new_test.H2AT.test_20_valid_token_packet_requires_successful_reader_exit_without_live_child -v`\n   1/1 PASS, exit0,0.341s. Valid anonymous token packet is insufficient unless guarded child exits0 within2s.\n6. `bash -n h2at-future-owner-command.sh`: PASS exit0, no contents executed.

**20 DISTINCT NEW tests have passing evidence across targeted runs, NOT a claimed final single all19 run.** Zero failures in these invocations. Source pins/four refs remain literal production values. Four-proof tests use synthetic manifests and explicitly patched role refs plus mocked historical-report check; real raw SHA/OCI parsing still used. Reader tests16/17 use fabricated private SQLite and mock observer registration, while separate ordinary CPython test13 installs exact real frozen guard and denies synthetic socket event with NO actual socket or SDK import. Auth/SDK/runtime/registry are doubles; these are source evidence, never live OAuth/OCI/Docker proof.

## Remaining blockers and ONE precise future approval packet

No H2AT SDK/auth/credential/registry/Docker/scan/Cloud operation performed. Actual SDK source pin/current local prerequisites, supported refresh/re-auth availability, post-auth cache format/type/expiry/no-sidecars, registry permission/raw child proofs, local image bindings/DB validity and OFF runtimes/three scans remain UNVERIFIED. Interactive consent/OTP/browser requirement STOPs as AUTH_FAILED_OR_INTERACTIVE_REAUTH_REQUIRED; any future login would need a later exact separate consent, not auto fallback.

ONE request with **three separately named scopes**, owner must explicitly approve all before the command:
A. One <=90s supported existing-Owner auth cache load/refresh in existing isolated SDK/config, Google OAuth/revalidation traffic plus SDK cache/config-store writes only; may make SDK-internal HTTP retries. No login/ADC/IAM/billing/Cloud resource changes. stdout/stderr/file/HTTP logs disabled, old SDK log garbage collection disabled.
B. If A and guarded fresh USER cache validation PASS, one fresh four-pinned-child manifest GET workflow (<=4 requests,<=2MiB response total), no repeats/redirects/layers/push.
C. If four immutable proofs PASS, one new conditional OFF-only runtime workflow: Mediator runtime only then <=3 new Grype scans + remaining runtimes; existing DB/local images only, max4200s child,>=4GiB disk, no pulls/builds/updates/hosted deployment.

Bootstrap itself downloads13 pinned public GitHub source files (each<=100000bytes) into NEW private directory, no unrelated cleanup. No provider provisioning or paid Cloud compute; local CPU/disk used. Existing registry metadata reads may be metered under existing provider pricing; do not guarantee zero account charges. No billing configuration change or new usage-based service authorized by this source task. STOP on any marker/source/owner/identity/evidence/network/cache/security/runtime failure. Preserve consumed attempts, partial receipts and exactly owned cleanup outcomes; never delete markers or retry. No CVE acceptance, security PASS, hosted acceptance or production enablement implied.

ONE hash-verified future command, paste only AFTER explicit A+B+C approval in existing OLDX-Ubuntu-24.04 WSL terminal; **NOT EXECUTED**:

```bash
sudo bash <<'H2AT'
set -euo pipefail
test "$(id -u)" = 0
umask 077
for p in /root/.oldx-step05-h2at-supported-owner-auth-once-20261129 /root/.oldx-step05-h2at-sdk-free-reader-once-20261129 /root/.oldx-step05-h2at-four-child-proofs-once-20261129 /root/oldx-h2at-recovery-20261129; do
  if test -e "$p" || test -L "$p"; then echo H2AT_STOP_EXISTING_ATTEMPT; exit 2; fi
done
task_dir=$(mktemp -d /root/oldx-h2at-source-XXXXXXXX)
while read -r revision blob path; do
  mkdir -p "$(dirname "$task_dir/$path")"
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 40 --max-redirs 0 --max-filesize 100000 --output "$task_dir/$path" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/$revision/$path"
  test "$(git hash-object "$task_dir/$path")" = "$blob"
done <<'PINS'
9f315cbef18d809ecf95a63fd5e1755095f330ce 3a3673063ab54f14311eccf2d17fc7e69ba0733f scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py
9f315cbef18d809ecf95a63fd5e1755095f330ce 80c0544ce4a2ef835fea6f82b63ff654ed3c45be scripts/step05_h2at_recovery_runtime_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf e62a557ab837cc7edd56e0d5dd6bc2818e8d91c6 scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf ff0d90b05a5143e9ad20f1877af6e33cbd17dddd scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf 5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163 scripts/step05_h2ap_cached_owner_token.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf 5e000710968971fe27820162a0120b7476fac38d scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf 23c4fd5edf35799522361b69d1dc9d04a0be8e39 scripts/step05_h2aq_corrected_runtime_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf cfbb37d59603dd6cab1abe44a266380f4df00aa6 scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf 5db17708caad89f0c49502eb343c71f3120b1260 scripts/step05_h2ao_selective_continuation_once_20261129.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf b7f7eb42ba4a72fb6959ca06e52cff55b3b30ae5 scripts/step05_h2ao_oci_identity.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf b9b57daa9a5b5f0304afc9cfc758630793454c07 scripts/step05_h2am_acceptance_support.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf 3adfb06ca66d6175f089ea797df21ca767779cca scripts/step05_h2am_selective_acceptance_once_20261128.py
c4ac8bd66e4f40b2ac257d6ec9e1fc5d828d59bf c1cfcfa2f224e9a47dd6e896730c73e927b9b483 deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json
PINS
/usr/bin/python3 -I -B "$task_dir/scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py" \
  --owner-approved-h2at-user-auth-cache-write-once \
  --owner-approved-h2at-four-pinned-gets-once \
  --owner-approved-h2at-conditional-off-runtime-once
H2AT
```
