# BAJUTO Step05 H2AQ — additive receipt-pin correction, actual source/offline evidence

Date2026-11-29 IST. ONLY security-hardening-review.
Start remote HEAD f3c2c31c9dbaff147cd67189398369b44b5bca09.
Corrected-runtime immutable source fbec48006b7bf19748b4a4e2046c2a9a730fdd61.
Wrapper/tests source 0ec653408dcd661af00a60df9b66dcefdb48bf63; final documentation commit follows.
Status SOURCE_IMPLEMENTED_OFFLINE_VERIFIED; NO live execution. Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO.

## Confirmed fault and narrow additive correction

The prior frozen H2AO pin had66 hex characters and could never equal hashlib.sha256(...).hexdigest(). This was a source transcription error, not proof that owner evidence changed.
INCORRECT historical frozen value:
99a455c5bedd435c0f72b0c9aacadcb96d8949db9cb1d2bff518416ca1b18e958f
CORRECT owner-verified64-character value from H2AQ checkpoint:
99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f
The two extra characters ca were removed ONLY in a new separately versioned runtime. Original frozen H2AO/H2AP, their Git blobs, source references, receipts, markers and earlier diagnostic history remain unchanged.

Added:
- scripts/step05_h2aq_corrected_runtime_once_20261129.py — corrected64 pin plus strict pin-format guard, fresh H2AQ runtime namespace and parent/legacy replay guards.
- scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py — separate default-OFF H2AQ acquisition/handoff wrapper.
- tests/integration/step05_h2aq_corrected_pin_new_test.py —13 distinct NEW regressions.
Updated this receipt, AGENTS.md, living Handoff and current H2AQ source-fault checkpoint; Issue #17 records final verified SHA.

A new delta regression reverses ONLY the corrected pin, namespace substitutions, explicit pin-format guard and new parent/legacy guard; the resulting bytes equal the original frozen H2AO runner exactly. Thus unrelated history/OCI/platform/nonroot/rootfs/probe/OOM/error/cleanup/scan controls were not rewritten or relaxed.
Existing application/features, image digests, SA/UID pins, Dockerfiles, lockfiles, Firebase and15-step sequence untouched. Owner local modified Handoff and untracked .firebaserc remain intact; no reset/pull/force push/main change. Isolated source tested, GitHub expected-HEAD fast-forward commits with [skip ci].

## Strict reuse and new replay boundaries

Original H2AP wrapper blob cfbb37d59603dd6cab1abe44a266380f4df00aa6 is loaded only as a hash-verified library; its cli()/entrypoint is NEVER called. Its exact source downloader, HTTP/OCI/config verification, cached-token loader, private receipts, proof rehash and one-handoff logic are reused. The proof-acquire loop is adapted only to the H2AQ marker/scope. Original H2AO file remains a byte-verified dependency, never an executed entrypoint. The child command points ONLY to the new corrected H2AQ runtime.
Unchanged token helper5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163, identity b7f7eb42ba4a72fb6959ca06e52cff55b3b30ae5, H2AM support b9b57daa9a5b5f0304afc9cfc758630793454c07, H2AM module3adfb06ca66d6175f089ea797df21ca767779cca and proposal c1cfcfa2f224e9a47dd6e896730c73e927b9b483 remain frozen.
New runtime blob23c4fd5edf35799522361b69d1dc9d04a0be8e39 is fetched only from immutable fbec48006b7bf19748b4a4e2046c2a9a730fdd61 or exact local bytes; independently verified before import and handoff, alongside original frozen dependencies.

Both NEW flags required:
--owner-approved-h2aq-four-proofs-once
--owner-approved-h2aq-corrected-runtime-once
Without BOTH: OFF before source load/token/HTTP. Existing prior H2AP approval does not authorize this new corrected execution.
New acquisition marker .oldx-step05-h2aq-four-child-proofs-once-20261129.
New runtime namespace .oldx-step05-h2aq-runtime-* for preflight/runtime/GET/global ledger; evidence oldx-h2aq-proofs-* and oldx-h2aq-runtime-selective-*; unique oldx-h2aq-runtime containers/labels.
Before token/GET and before handoff, check all original H2AP/H2AO marker/ledger namespaces AND all new H2AQ runtime scopes. Any original/new marker/ledger present or symlink means STOP, not deletion/replay. Expected old H2AM/H2AN/H2AJ/H2AK consumed markers are instead validated by preserved history gates, never reset.
New corrected runtime independently rejects legacy H2AP/H2AO attempts, requires exact H2AQ parent marker/scope/refs, matching registered proof directory, parent FOUR_PROOFS_COMPLETE and handoff ATTEMPTED with all four COMPLETE fixed-ref/hash records. It refuses optional manifest GET/token-FD flags: no fifth request. Parent namespace consumption is required, not bypassed. Existing H2AM semantic checks still require IMAGE_BINDING failure, original Mediator COMPLETE scan/bytes, no old runtime or other3 scans.

## Prior AP receipt reconciliation is explicit

Owner's latest checkpoint reports exact old AP269-byte prewrite STOP, failure PRIOR_H2AM_SUMMARY_SHA_DRIFT, no role attempts/proofs/handoff and no original AP/AO markers; earlier copied AP expected checksum was unreconciled.
H2AQ does NOT silently trust that earlier AP checksum or rewrite the old summary. It requires exact raw-byte equality with the deterministic269-byte sorted/indented/newline failure serialization produced by the unchanged H2AP source and owner-attested fields. Also requires all four named old proof files AND per-role receipts absent, snapshots its actual verified bytes SHA, and rereads protected evidence before GET/handoff.
This source-derived canonical-byte check is NOT a claim that this assistant reread the live old receipt, nor proof of global historical network absence. Actual old bytes/ownership/marker reconciliation still runs only in future owner-approved preflight. Different/extra fields, serialization, files or attempts STOP as UNRECONCILED/ROLE_ATTEMPT. No acceptance of an arbitrary replacement receipt.

## Proof/auth/runtime guarantees retained

Before acquisition marker: root existing WSL, frozen sources/proposal, corrected old H2AM64 SHA and full semantic history, exact prior AP failure bytes, local Owner/oldx-staging config, native ELF/mode checks, private existing DB and>=4GiB local evidence space.
Cached native-SDK USER token helper is reused unchanged: root-owned native interpreter, no refresh/login/impersonation/SDK-store mutation, read-only immutable cache connections, audit-denied network/writes, anonymous memory IPC, no token argv/env/file/log. Valid token expiry180..3700 seconds required BEFORE H2AQ marker. Expired/missing token or SDK read-only incompatibility STOPs; no auth workaround.
At most one exact HTTPS child manifest GET per role, four existing pins unchanged; no tags/HEAD/redirect/proxy/retry/layers/pull/build/push. TLS, bounded10s socket/20s body deadline and512KiB body cap,200/identity encoding/exact OCI or Docker schema2 child media/optional exact digest header, raw SHA matching immutable ref, config/layer validation. Private0700/0600 fsync durable attempted/complete/failed receipts; preserve partial proof files. Any auth/header/hash/schema/config/write failure stops all later requests and handoff.
Mediator original report SHA e89c68fb7838173cbcca4ac3c365584e63a370480867961ac866065bbe6e3f92, decoded config44c8657a5aad46d7aa1192e73af0a338200c61720f47b0ebe8d19faa3613f1e2 and32372-byte length must match child descriptor. Historical57 findings/18HIGH/0Critical reused; NEVER Mediator Grype. Old converted31285... manifest not substituted. Four proofs and exact source bytes rehashed independently before ONE separately approved corrected runtime call.
Only Mediator OFF runtime first; only on PASS one scan/OFF-runtime each remaining3. Existing Linux/AMD64/Node24/nonroot/read-only/networknone/health200/Product503/SIGTERM/OOM/owned cleanup/default-OFF gates unchanged. Durable primary error/logs/scan receipts; no automatic retry or repeated completed scan.
Child bounded4200s/output guard, tokenless environment; verify exact private summary SHA/new scope/all4 completion, not exit0 alone. Success remains local OFF evidence / SECURITY HOLD, not CVE acceptance or G2/Step05 completion.

## Actual NEW focused offline tests

All tests use isolated temporary fixtures and SDK/HTTP/child doubles; no actual owner receipt reads, OAuth SDK, gcloud, registry GET, Docker, Grype, Cloud operation or production action. No old21/26/19 cases run. Only pure fixture make() imported from old test module; no old TestCase inherited/discovered/executed.
1. python3 -B -m unittest discover -s <isolated-source>/tests/integration -p step05_h2aq_corrected_pin_new_test.py -v
   Initial13 NEW methods:12PASS/1ERROR,2.756s,exit1. Case02 used nonexistent old filename selective_acceptance instead of selective_continuation. Corrected fixture pathname; no assertion weakened.
2. python3 -B -m unittest step05_h2aq_corrected_pin_new_test.H2AQ.test_02_frozen_sources_unchanged_and_corrected_runtime_only_approved_delta -v
   Only affected NEW case:1/1PASS,0.017s,exit0.
3. bash -n <isolated-source>/future-h2aq-approved-command.sh
   Syntax-only exit0; no commands in it executed.

Total13 DISTINCT NEW methods have passing evidence, not a claimed final13-case full-suite invocation. Production-pin test01 NEVER patches the pin or hash to fit fixtures; exact unmodified executable64 value is checked against owner-verified literal, and impossible66 value fails before IO. This specifically prevents the previous test-fixture masking of the transcription fault.
History semantic cases use an explicitly disclosed SHA double for synthetic summary bytes while keeping production pin UNPATCHED; these tests are not live owner-file cryptographic evidence. Wrong stage/prior runtime still rejected. Tests also cover frozen-byte equality, all old/new replay namespaces, defaultOFF, strict prior AP serialization, four proofs/no Mediator rescan, auth/hash STOP, separately approved exactly-one handoff, runtime source drift, complete parent proof gate/no extra GET, and exact corrected child path/new summary scope.

Local tested/uploaded Git blobs match:
runtime23c4fd5edf35799522361b69d1dc9d04a0be8e39 / SHA256f4019b44cf1fc17d17e92176d98fc52ee6fe3236d4bf341913e1f41427d131ce;
wrapper5e000710968971fe27820162a0120b7476fac38d / SHA2566fb30c086f33dd01be9f637b340766fd6e8f58d9af26d8fb26f7b14aaddb2cc1;
tests75177d35c21147e2f43e89d290d60d189194efc4 / SHA2569de57e088753222399dd0ad191c53a173855239223fb337f062acc5c559c0fa4.

## Remaining blockers and ONE future owner packet

No actual corrected preflight/proofs/config binding, token availability, Docker/DB readiness, runtime health or new three-role scan evidence has been established. Existing18HIGH Mediator findings remain HOLD. Old AP269-byte canonical reconciliation and original/new marker inspection remain future gates; cached-token expiry may independently STOP before marker. No live acceptance, no Step05 DONE/G2 PASS.

Request ONE fresh action-specific approval for:
- Hash-verified new H2AQ bootstrap and immutable source retrieval only; frozen AP module loaded as library, never its old entrypoint; original H2AO never invoked.
- Corrected64 H2AM receipt and strict prior history/AP-byte/marker checks, unchanged cached-only Owner token load, no refresh/login.
- One exclusive NEW H2AQ attempt: at most four exact child manifest HTTPS GETs, one per role; raw SHA/config checks and private evidence retention.
- Only after all4 proof/source gates, ONE new corrected H2AQ runtime attempt: Mediator OFF runtime ONLY, then conditional one scan/runtime each Gateway/Backend/Reader. Exact owned container cleanup only; stop on first failure/unknown; preserve every marker/evidence file. No duplicate scans or old replay.
- No image build/pull/push, registry writes, IAM/Billing/Cloud Run/KMS/Firebase, production, cloud storage, CVE acceptance or paid service provisioning.

No cloud cost incurred in this source task. Future small registry transfer may incur normal provider charges; local scans/runtime use existing machine resources. Do not promise the command completes if cached auth/history/proof/native readiness fails.

ONE WSL-root command, ONLY AFTER this new approval, in existing OLDX-Ubuntu-24.04 ROOT terminal (syntax-checked, NOT executed):
```bash
bash -lc 'set -euo pipefail
umask 077
test "$(id -u)" = "0"
for f in /root/.oldx-step05-h2ap-four-child-manifests-and-h2ao-once-20261129 /root/.oldx-step05-h2ao-selective-continuation-once-20261129 /root/.oldx-step05-h2ao-local-readonly-preflight-once-20261129 /root/.oldx-step05-h2ao-one-mediator-manifest-get-once-20261129 /root/.oldx-step05-h2ao-image-evidence-20261129 /root/.oldx-step05-h2aq-four-child-proofs-once-20261129 /root/.oldx-step05-h2aq-runtime-selective-continuation-once-20261129 /root/.oldx-step05-h2aq-runtime-local-readonly-preflight-once-20261129 /root/.oldx-step05-h2aq-runtime-one-mediator-manifest-get-once-20261129 /root/.oldx-step05-h2aq-runtime-image-evidence-20261129; do
  test ! -e "$f"
  test ! -L "$f"
done
d=$(mktemp -d /root/oldx-h2aq-approved.XXXXXXXX)
mkdir -m 700 "$d/scripts"
curl --fail --silent --show-error --retry 0 --max-redirs 0 --max-time 40 --proto "=https" --output "$d/scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/0ec653408dcd661af00a60df9b66dcefdb48bf63/scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py"
test "$(git hash-object "$d/scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py")" = "5e000710968971fe27820162a0120b7476fac38d"
curl --fail --silent --show-error --retry 0 --max-redirs 0 --max-time 40 --proto "=https" --output "$d/scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/1b643487824739290839124269195c32fa7c850d/scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py"
test "$(git hash-object "$d/scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py")" = "cfbb37d59603dd6cab1abe44a266380f4df00aa6"
curl --fail --silent --show-error --retry 0 --max-redirs 0 --max-time 40 --proto "=https" --output "$d/scripts/step05_h2ap_cached_owner_token.py" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/1b643487824739290839124269195c32fa7c850d/scripts/step05_h2ap_cached_owner_token.py"
test "$(git hash-object "$d/scripts/step05_h2ap_cached_owner_token.py")" = "5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163"
python3 -I -B "$d/scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py" --owner-approved-h2aq-four-proofs-once --owner-approved-h2aq-corrected-runtime-once'
```
This verifies3 bootstrap Git blobs; at most five original frozen dependencies plus one corrected runtime source may then download from their immutable commits, no source retries. Never execute the old H2AP/H2AO commands again. On failure use private summary/path, do not rerun/reset. Preserve all HOLDs and15-step sequence.
