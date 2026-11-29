# BAJUTO Step05 H2AR — source-only first-denied audit NAME diagnostic

Date2026-11-29 IST. ONLY security-hardening-review.
Start remote HEAD5b22a9fff826f99d816d6fbb8a4b8bcaa224fb6b.
Source commit 013a5b4f650a189562bdf9f63d27751c74f0e54c; documentation commit follows.
Status SOURCE_IMPLEMENTED_OFFLINE_VERIFIED; ACTUAL_H2AR_DIAGNOSTIC_NOT_EXECUTED.
Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO.

## Actual evidence and exact remaining blocker

Latest owner H2AQ receipt was checksum-verified and reported OWNER_TOKEN_SDK_NETWORK_OR_MUTATION_FORBIDDEN before any proof request marker/handoff; four roles NOT_ATTEMPTED/no proofs. It is a human-approved attempt that MUST NOT be replayed despite marker absence.
Its original summary SHA is838b3e8622d8dc4117ab8232733d7fe5601d0e60e3cec74bcb9ff8d34dc75590 (64 hex). Existing frozen helper emits one generic error for several audit events.
The actual FIRST denied SDK event name, its origin and cached-token validity remain UNKNOWN. No event was identified from a live SDK run in this source task. Do not infer actual network, harmless mkdir, expiry or corruption from the generic denial. Source does not fix/allow an unknown SDK action.

Read current AGENTS, living Handoff, H2AR task/owner STOP, H2AQ source/receipt, frozen token helper and Issue #17. No old probes, SDK startup/credential reads, directory inventories, registry/image/scan/build/Cloud checks repeated.

## Changed files / preservation

Added:
- scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py — one separately gated diagnostic parent/child, no proof/runtime continuation.
- tests/integration/step05_h2ar_first_denied_name_new_test.py —18 distinct NEW offline cases.
Updated this receipt, AGENTS.md, living Handoff and existing H2AR next-task checkpoint; Issue #17 records verified final SHA.
Original cached-token helper remains exact Git blob5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163. H2AQ/H2AP/H2AO and all old source/receipts/markers/images/role/rollback pins unchanged. No unrelated app/features, SDK install/configuration, auth, Rules, IAM, Billing or15-step sequence changes.
Owner local modified Handoff and untracked .firebaserc preserved; local branch remains behind358. Isolated temporary source used for tests, no reset/pull/force push/main modification. Intended6 files only; GitHub expected-HEAD fast-forward commits with [skip ci].

## Privacy and unchanged hard denial

Default OFF unless new exact --owner-approved-h2ar-sdk-audit-name-once. Old H2AQ approval is not reused.
The parent verifies root existing WSL, exact frozen helper blob, existing isolated local Owner/oldx-staging configuration/no credential override or impersonation, native root-owned ELF inside installed SDK, pinned prior H2AQ receipt/failure scope/no role attempts, and expected old marker/ledger absence. No live gcloud/API check.
New parent and child exclusive markers .oldx-step05-h2ar-sdk-audit-name-once-20261129 and .oldx-step05-h2ar-sdk-audit-child-once-20261129; dedicated fixed private evidence namespace.0700 directory/0600 exclusive files, file+directory fsync. Child requires exact parent scope/nonce/source hash/helper blob and claims its own marker BEFORE SDK import/load. Parent/child marker or existing evidence means STOP, never delete/reset/retry.
No marker/receipt contains observed private paths, event args, SDK output, auth headers, account values, token, exception text/class/traceback, frames or stack. Receipts contain only closed event/result enums, source/prior checksum, exit code and HOLD/NO-GO. Diagnostic prints result, FIRST safe event NAME, receipt checksum and production state; it intentionally does NOT print a private evidence path. Fixed owned locations are defined in reviewed source for authorized local inspection.

Frozen helper.sandbox(CONFIG) remains the actual policy: exact same immutable read-only SQLite restrictions and original hard deny of network/process/filesystem mutations. No output-label permission is used to allow an event.
A short registration adapter wraps the original callback, calls it FIRST with the original arguments and re-raises the SAME original denial without inspecting exception contents. The adapter restores sys.addaudithook immediately after registration; no audit hook is removed/disabled. A safe canary verifies this observer was actually installed; suppression/failure means STOP before SDK.
Only when the original callback denies does the observer retain ONE hard-coded safe label. No argument/exception/frame object is retained. Unknown labels become DENIED_EVENT_UNKNOWN, never raw names. Once denied, a terminal latch rejects all subsequent audit events, preventing an SDK catch/fallback from being allowed through. IPC failure still re-raises the original denial; it never permits the operation.
The first safe packet is emitted immediately to a dedicated anonymous pipe. Native child raw stdout/stderr are discarded, never logged; parent reads at most1025 bytes, enforces exact small JSON schema/closed enums and rejects extra keys/duplicates/arbitrary labels or payloads. No token packet or SDK output is an accepted protocol value.
Parent launches ONE native isolated Python child (-I -B, allowlisted environment, no token args/env) with15s response bound, then stops ONLY that own child if still running, at most once, with2s bounded reap. Timeout/malformed/missing IPC produces UNKNOWN, no retry. A normal diagnostic DENIED return0 means only that safe denial classification was captured, NOT auth/runtime/security PASS.
Child performs at most ONE store.Load(account=OWNER,prevent_refresh=True,allow_account_impersonation=False). No helper main(), token print/IPC, refresh/login, credential change, registry call or continuation. If no denial occurs, user-type/token shape/expiry180..3700s are checked internally and only a fixed missing/stale/valid-no-denial status is returned. The credential/token never leaves child memory.

Safe event label set includes open/sqlite3.connect, named socket creation/DNS/connect/bind/send events, subprocess.Popen and fixed exec/spawn/system/mkdir/remove/rmdir/rename/chmod/chown/link/symlink/truncate names. It is an OUTPUT allowlist, never an operational allowlist. All other denied labels map UNKNOWN.
Unexpected errors use fixed UNKNOWN/guard-unverified/preflight labels; even invalid CLI arguments are not echoed. No str/repr of SDK exceptions/arguments is used. Dynamic SDK paths and private origin data are not collected.

## CPython limits and alternative evaluation

Official CPython docs state hooks may raise to abort an event and registration can be suppressed by an existing RuntimeError hook; caller cannot simply assume installation. We therefore verify a canary and fail closed. Python audit hooks are NOT an OS sandbox; this task makes no stronger isolation claim for malicious native SDK code or unaudited operations.
References: https://docs.python.org/3/library/sys.html#sys.addaudithook and https://docs.python.org/3/library/audit_events.html .
A NEW ordinary CPython child with the real frozen policy successfully observed a synthetic sys.audit event and preserved the hard denial; NO SDK was imported/run in that test. Actual native SDK interpreter behavior remains unverified until the separately approved diagnostic. If registration/IPC/guard behavior is uncertain, report UNKNOWN and prefer passive source inspection, not hook removal or repeated live probes.

Source review of the existing helper confirms prevent_refresh=True does not promise zero import/loader audit events. Generic denial alone does not identify whether import-time dependency setup or a later cache path was involved.
A standalone immutable-cache reader could theoretically avoid SDK imports, but its native cache schema, exact Owner/user binding and expiry semantics are not validated here, and the actual triggering event is unknown. No replacement auth reader or permission exception was introduced. The pure cached-state classifier/doubles verify missing/stale/non-user STOP behavior only; they do not establish a safe real credential-store alternative. Decide any corrective path only after the safe event classification, then inspect only relevant passive SDK source. No blind mkdir/socket allowlist or normal gcloud token command is proposed.

## Actual NEW focused offline test evidence

1. python3 -B -m unittest discover -s <isolated-source>/tests/integration -p step05_h2ar_first_denied_name_new_test.py -v
   Initial16 NEW methods:16/16PASS,1.778s,exit0, no failures.
2. python3 -B -m unittest step05_h2ar_first_denied_name_new_test.H2AR.test_01_default_off_no_sdk_source_or_parent_access step05_h2ar_first_denied_name_new_test.H2AR.test_17_unpatched_prior_hash_format_and_no_private_argument_echo step05_h2ar_first_denied_name_new_test.H2AR.test_18_exact_default_off_entrypoint_no_sdk_and_no_false_stop -v
   After argument-privacy/hash-format hardening: one affected NEW plus two added methods,3/3PASS,0.220s,exit0.
3. bash -n <isolated-source>/future-h2ar-diagnostic-command.sh
   Syntax-only exit0; no command inside ran.
Total18 DISTINCT NEW methods have passing evidence, not a final18-case full-suite claim. No old13/21/26/19 tests, builds/scans/probes repeated. No unresolved test failure.
Coverage: first-only/same denial, opaque args never formatted, unknown labels, failing publisher/hard-deny preservation, unchanged network/process/write/SQLite policy, readonly vs rw, suppressed registration, registration API restored, single prevent-refresh SDK DOUBLE, missing/expired/user boundaries, token/exception/path/duplicate-key payload rejection, bounded own-child-only stop/no retry, old markers/prior receipt unchanged, root-private name-only receipts, unpatched64 pin format, invalid arguments suppressed.
Two NEW ordinary-Python subprocess tests were actual offline processes: (a) real CPython registration with synthetic sys.audit("os.mkdir",DUMMY...) only, which does NOT call mkdir/SDK; (b) exact default-OFF CLI with no SDK access. All SDK/token/credential/native-child/network behavior was mocked. No native SDK interpreter, owner credential files, registry, Docker, Grype, gcloud or Cloud operation ran.

Tested local files equal uploaded Git blobs:
diagnostic ff0d90b05a5143e9ad20f1877af6e33cbd17dddd / SHA2566cebe5baf8efc9704b76ef1c64a23f721b792e970b56ccc23c0b6bdb12f5b726;
tests c888f430ab7e1c74232af1420df3db5dc012c9d6 / SHA25686e37284e6ac6fb3499b91a0988a9b5c7e56619d258945c814951c5c87cfff63.

## ONE future separately approved diagnostic — NOT executed/authorized now

Approve ONE H2AR name-only diagnostic only:
- Two fixed hash-verified GitHub source bootstrap downloads; no other research/download.
- Root/local Owner/project/native-source/receipt/marker checks, new exclusive H2AR parent+child claim/evidence, no old retry/reset.
- One bounded native SDK cached-load observation under UNCHANGED denial/readonly policy; NO refresh/login. At most15s response plus2s own-child cleanup. Only a safe event label/result/checksum may leave the child; no args/paths/tracebacks/SDK messages/token.
- No registry/image/OCI request, OAuth endpoint, H2AQ/H2AP/H2AO execution, Docker/Grype, build/pull/push, Cloud Run/IAM/KMS/Firebase/Billing/production or CVE acceptance. No automatic correction/continuation based on the result.
- On unknown/preflight/cache failure, STOP and preserve new/old evidence; no diagnostic retry or audit weakening.

ONE WSL-root command for AFTER explicit approval, existing OLDX-Ubuntu-24.04 ROOT terminal, syntax-checked only:
```bash
bash -lc 'set -euo pipefail
umask 077
test "$(id -u)" = "0"
test ! -e "$HOME/.oldx-step05-h2ar-sdk-audit-name-once-20261129"
test ! -L "$HOME/.oldx-step05-h2ar-sdk-audit-name-once-20261129"
test ! -e "$HOME/.oldx-step05-h2ar-sdk-audit-child-once-20261129"
test ! -L "$HOME/.oldx-step05-h2ar-sdk-audit-child-once-20261129"
test ! -e "$HOME/oldx-h2ar-sdk-audit-name-20261129"
test ! -L "$HOME/oldx-h2ar-sdk-audit-name-20261129"
d=$(mktemp -d)
mkdir -m 700 "$d/scripts"
curl --fail --silent --show-error --retry 0 --max-redirs 0 --max-time 40 --proto "=https" --output "$d/scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/013a5b4f650a189562bdf9f63d27751c74f0e54c/scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py"
test "$(git hash-object "$d/scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py" 2>/dev/null)" = "ff0d90b05a5143e9ad20f1877af6e33cbd17dddd"
curl --fail --silent --show-error --retry 0 --max-redirs 0 --max-time 40 --proto "=https" --output "$d/scripts/step05_h2ap_cached_owner_token.py" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/1b643487824739290839124269195c32fa7c850d/scripts/step05_h2ap_cached_owner_token.py"
test "$(git hash-object "$d/scripts/step05_h2ap_cached_owner_token.py" 2>/dev/null)" = "5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163"
python3 -I -B "$d/scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py" --owner-approved-h2ar-sdk-audit-name-once'
```
Current exact blocker is the UNKNOWN first denied SDK event; cached-token validity remains unknown too. The diagnostic is prepared, not executed. No new cloud spend incurred; existing SDK machine only, no provider resource provisioned. Mediator historical57 findings/18HIGH/0Critical remains unchanged/HOLD, no scan repeated. Step05 ACTIVE and all security/hosted/G2/G4/G8 gates HOLD; production OFF/NO-GO;15-step sequence preserved.
