# Step05 H2AS — SDK-free USER-cache source receipt — 29 Nov 2026

Status: SOURCE IMPLEMENTED; live assessment NOT AUTHORIZED / NOT EXECUTED. Source commit `c687664d646ba03334534ed8ed8a509fe5dd14c4`; baseline `ad22d3be41e368a35ccf47fe5f0b93c8dc727115`. Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO. Existing 15-step sequence and all old one-shot evidence/markers preserved.

## Passive installed-source findings

Inspected only relevant installed SDK text using ordinary WSL Python, never imported/executed SDK or opened its credentials/config/database. SDK VERSION 594.0.1.
- credentials/store.py SHA256 `0bdb8dbdc2f08bd5016caa937994a65a21b8ec859521c35388348dfb3525b6fa`: Load/_Load prevent_refresh skips refresh, but does not eliminate imports/initializers.
- credentials/creds.py SHA256 `af6b60dd4e30c7438af090b0556812814881967a90f483a3c294db96da7bc878`: SqliteCredentialStore, AccessTokenCache, CredentialStoreWithCache establish default-universe USER account-key association. Constructors perform CREATE/schema migration/private-file/config operations; bypassing those constructors is necessary.
- bundled urllib3/util/connection.py SHA256 `03f7b22e9e90cde4ec5a2968a54c7527f0395b9687b29311c65f4a4163f1a266`: conditional import-time IPv6 probe constructs socket(AF_INET6), then loopback bind, through module-level HAS_IPV6. CONFIRMED possible SDK-dependency socket site. Actual H2AR originating callsite/import chain remains UNKNOWN: event-name-only evidence cannot prove this was the origin. No connect/DNS/HTTP success inferred.

CONFIRMED schema: credentials(account_id TEXT PRIMARY KEY,value BLOB); access_tokens(account_id TEXT PRIMARY KEY,access_token TEXT,token_expiry TIMESTAMP,rapt_token TEXT,id_token TEXT,regional_access_boundary TEXT,regional_access_boundary_expiry TIMESTAMP). SDK USER JSON has eight exact keys type/client_id/client_secret/refresh_token/revoke_uri/scopes/token_uri/universe_domain; authorized_user and default googleapis.com use exact owner account key. Alternate universe/suffixed identity/regional boundary formats are rejected rather than guessed.

## Additive source / boundaries

`scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py`, Git blob `e62a557ab837cc7edd56e0d5dd6bc2818e8d91c6`, SHA256 `5c9df3bf315717a55cb989a815f6f7d420a7cb490df511da621b790eac0c2a32`.
`tests/integration/step05_h2as_sdk_free_cache_new_test.py`, Git blob `c843c33da16ba60d452a8426638c70f751429e1d`, SHA256 `6bb8360687592a35eb0d6c94c421dbdd7ab30d02abe56226caf76693bccbf502`.

Default OFF, separate H2AS parent/child markers and evidence namespace, consumed H2AR receipt SHA256 `b9aeff3479198572e896c30190a318aa550afcb45700610c08233954bddc7886` prerequisite. Parent/child scope/attempt/source bindings checked. Frozen H2AR/helper unchanged; imports of those source helpers do not call their old entrypoints. No SDK import/interpreter/launcher, login, refresh, token command, registry or old runner.

Strict SDK source hash/version pin. Ordinary native root-owned ELF Python in isolated environment. Exact immutable readonly SQLite URIs still checked by the unchanged frozen audit guard; cached original stdlib connector emits that same audit event, NOT a socket exception or audit bypass. Query-only/trusted-schema-off, restricted SQLite authorizer; exact schema; no views/triggers/extra columns. Pre/post file metadata identity, private regular singly-linked bounded files, reject even empty WAL/SHM/journal; never checkpoint/copy/repair caches.

Only exact configured Owner + oldx-staging/default universe; reject impersonation/auth overrides through reused owner check. Read USER type/schema/metadata associations as restricted projections, not full credential JSON/client_secret/refresh_token into Python. Access token only in guarded child RAM, discarded immediately; no token crosses pipe. Status-only bounded IPC, SDK output discarded, fixed safe result codes, child timeout/cleanup. This is local trusted-cache association only, NOT independently verified remote Google identity/project authorization. Root compromise/concurrent hostile root is outside this offline assurance.

Expiry requires UTC SDK TIMESTAMP and 180..3700 seconds remaining; unknown/missing/expired/ambiguous/unsupported cache fails closed. No assertions about actual cache contents/existence/expiry were made. Credentials/database were NOT opened in this task. Token is never persisted, printed, hashed, placed in argv/env, or sent over IPC/network.

## Actual NEW offline tests

Ordinary WSL system Python, synthetic private fixture DBs only; no SDK execution, real credentials or Cloud.
Base command: `python3 -B -m unittest discover -s tests/integration -p step05_h2as_sdk_free_cache_new_test.py -v`.
- Initial 15 new methods: 7 PASS, 6 FAIL, 2 ERROR (exit1). Restricted SQL authorizer lacked LIKE.
- Affected methods 02/03/04/05/06/07/09/10/11/14 only: 3 PASS, 6 FAIL, 1 ERROR (exit1). Added required read-only typeof; qualified json_each.value/type.
- Same affected 10 methods: 10/10 PASS (exit0, 3.771s).
- Added methods16/17: 16 PASS;17 fixture ERROR (exit1, 0.251s). Synthetic config contained escaped line separators; fixture corrected.
- Method17 alone: 1/1 PASS (exit0, 0.217s).
- Methods01/08/12/13/15 previously PASS and unaffected. Total **17 distinct NEW methods have passing evidence**; no claim of a final single all-17 run. A preceding 16/17 tool response was truncated and is not counted as evidence.
Affected selection used `python3 -B -m unittest step05_h2as_sdk_free_cache_new_test.H2AS.test_XX_... -v`; exact method names retained in committed test file. Tests cover schemas/Owner/type/expiry/WAL/identity drift/read-only SQL/source drift/terminal guard/privacy/defaultOFF/no replay. Test14 runs fabricated-cache children under real frozen CPython audit guard; synthetic audit events prove socket/process/write denial without performing those operations. Existing tests/builds/scans/probes NOT repeated.
Future command syntax: `bash -n h2as-future-command.sh` PASS exit0; command NOT executed.

## Remaining exact blockers / ONE next approval

Actual cached USER compatibility, cache file permissions/schema/no-sidecars, unexpired token and strict SDK pin remain UNVERIFIED. No token acquisition/export, four manifest GETs, OCI proof handoff, image scan/runtime or hosted acceptance is authorized or completed. Mediator's existing scan remains 57 findings/18 HIGH/0 Critical; NEVER rescan. H2AR socket callsite still UNKNOWN, but SDK-free assessment avoids that dependency entirely.

Request ONE separately approved **local H2AS read-only cache assessment**, limited to pinned-source GitHub download and one guarded immutable read; output ONLY safe state/checksum. No credential writes, socket creation in credential child, refresh, registry, Docker, Cloud or old attempts. Estimated provider operation cost: zero (no provider service calls); local execution only. STOP on marker/source/owner/evidence/schema/expiry/WAL/audit failure, no retry, no marker deletion. Retain own source/private status receipt; no unrelated cleanup. CACHE_VALID_LOCAL_USER_ONLY still does NOT authorize acquisition/H2AO. If unsupported/missing/expired, STOP and propose a later explicitly approved supported auth refresh rather than weaken guard.

ONE future command, **only after that separate approval**, paste in existing OLDX-Ubuntu-24.04 WSL terminal (not executed here):

```bash
sudo bash <<'H2AS'
set -euo pipefail
test "$(id -u)" = 0
umask 077
for p in /root/.oldx-step05-h2as-user-cache-assessment-once-20261129 /root/.oldx-step05-h2as-user-cache-child-once-20261129 /root/oldx-h2as-user-cache-assessment-20261129; do
  if test -e "$p" || test -L "$p"; then echo H2AS_STOP_EXISTING_ATTEMPT; exit 2; fi
done
task_dir=$(mktemp -d /root/oldx-h2as-source-XXXXXXXX)
mkdir -m 700 "$task_dir/scripts"
while read -r revision blob name; do
  curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 40 --max-redirs 0 --output "$task_dir/scripts/$name" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/$revision/scripts/$name"
  test "$(git hash-object "$task_dir/scripts/$name")" = "$blob"
done <<'PINS'
c687664d646ba03334534ed8ed8a509fe5dd14c4 e62a557ab837cc7edd56e0d5dd6bc2818e8d91c6 step05_h2as_sdk_free_user_cache_assessment_once_20261129.py
013a5b4f650a189562bdf9f63d27751c74f0e54c ff0d90b05a5143e9ad20f1877af6e33cbd17dddd step05_h2ar_sdk_first_denied_event_once_20261129.py
1b643487824739290839124269195c32fa7c850d 5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163 step05_h2ap_cached_owner_token.py
PINS
/usr/bin/python3 -I -B "$task_dir/scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py" --owner-approved-h2as-readonly-cache-assessment-once
H2AS
```
