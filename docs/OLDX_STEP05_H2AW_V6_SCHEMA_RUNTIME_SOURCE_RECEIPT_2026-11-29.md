# BAJUTO Step05 H2AW — minimal v6 schema correction / runtime-only receipt

29 Nov 2026 IST; security-hardening-review ONLY.
Baseline `5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d`; source `78635d07a8825b6365925d027268c924bdbbb2fd`.
SOURCE READY / DEFAULT OFF. No live Grype/Docker/SDK/registry/Cloud operations.
Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO;15-step sequence preserved.

## Confirmed correction and actual prior evidence

H2AV stopped EXISTING_DB_SCHEMA_UNSUPPORTED; exact owner-printed summary SHA256 `adcf288c9c5a8808f72025b6ac6e51079386b9dfce73801c016dda1d7de5f70f`, fixed evidence namespace oldx-h2av-runtime-selective-20261129T124104Z-73219b0d. H2AV attempt is consumed; do NOT rerun/reset it. Its main marker was not independently observed; H2AW explicitly requires absence before continuing, not an assumption.

Confirmed source mistake: old regex accepted bare6.x.y, while official Grype0.122.1 [SchemaVer.String](https://github.com/anchore/grype/blob/v0.122.1/internal/schemaver/schema_ver.go) emits v6.x.y, passed through curator/ProviderStatus. H2AW support differs from frozen H2AV support by exactly ONE added 'v' in the full-match regex: `r"v6\.[0-9]+\.[0-9]+"`. Bare6, v5/v7, malformed/wrong types rejected. All remaining hash-status/error/UTC/<=120h age/path/owner/symlink checks and180s timeout are byte-identical. Exact actual DB version/build/path/age remains UNKNOWN; reaching the old error proves successful command/valid=true/no-error, not completion of checks after schema. No DB corruption inferred. Source fact reused from the confirmed checkpoint; no repeated source research or live version/status checks.

## Exact new files and reuse

- scripts/step05_h2aw_runtime_only_once_20261129.py — blob e049fe8b978e3276dccefe9966ce4f19d7310fde; SHA256 2812da9c443b51100e53d924c35b6b70fd01ba2e04fd26d8d87527a7b2b06cff
- scripts/step05_h2aw_runtime_support.py — blob 8493df4d87fcccef68346b21690fcd32e5a3963e; SHA256 85df696a5e184c3f16f90dfbb5dc4f3e6637889caa2bdd4c029bf598fef9517d
- tests/integration/step05_h2aw_schema_new_test.py — blob 83c8f4e0f1fb5d4e4233b51ec48017f420a8ecd6; SHA256 133a47e85e259ae37865fd2d46561c7a9a02a31ee95bcdd095386f29ba8388fa

Two additive source files + one NEW test file. Frozen H2AV/H2AU and older source/markers/receipts unchanged. Original retained-proof verifier a448501a461709a8a5b842006c3ad27ae06f8541 reused UNCHANGED; exact H2AU parent909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1 anchors all4 saved raw hashes/receipts/config proofs and historical Mediator config/report. No auth/token/SDK/registry acquisition capability added.

New H2AW preflight/main/global namespaces, default-OFF flag only. One prior-AV guard verifies exact pinned summary/schema STOP/plan, consumed preflight attempt matching fixed directory, absence of old AV main/global/role scan/runtime/identity/partial files, successful prior DB command with no timeout/overflow, explicit old offline/hash/age config, reused4-proof reference and exact old source hashes. Old source blobs pinned before imports. These files are rechecked before new main marker; ambiguity STOPs without retry. No additional diagnostic command/stage.

Fresh DB status choice: old command receipt is redacted and provides no independently pinned current DB file identity/hash. Reusing it as current validation would assume unchanged bytes/path. ONE new H2AW offline status<=180s is therefore gated on separate approval. Explicit hash-on-start=true, age=true/max120h, no DB/app updates/external sources, current schema/path/owner/UTC checks remain. No output cap increase or timeout/truncation conflation. No cached credential/token files read; inherited Owner/project scope reads config text only.

Only after old/new proof/DB/local image/historical config gates PASS: Mediator OFF runtime with old57/18HIGH/0Critical scan import (NEVER rescan), then one new scan/OFF runtime each Gateway/Backend/Reader. Acceptance class is exact AV source after namespace substitution (NEW test10); CPU/memory/PID/nonroot65532/networknone/read-only/caps/Node24/health200/Product503/SIGTERM/OOM/durable first error/owned cleanup controls retained. No app/image/Dockerfile/lockfile/Firebase/IAM/Billing/Cloud change or CVE acceptance.

## Actual NEW focused verification — one test group

`python3 -B -m unittest discover -s <isolated-source>/tests/integration -p step05_h2aw_schema_new_test.py -v`
**10/10 PASS; exit0;1.726s.**
Actual corrected executable validator tested with v6.1.3/v6.0.0 and invalid neighbors; valid/error/UTC/age/path/mode/symlink checks; exact one-character support delta; prior schema STOP/source/marker/proof-reference guard; old/new consumed barriers; isolated -I default-OFF/source tamper privacy; unchanged Acceptance/no Mediator scan.

Synthetic private dummy DB/status/prior summary files only; no real cache/evidence or tools. Prior summary SHA overridden ONLY for fabricated receipt fixture; golden production adcf... and H2AU909c... literal checks UNPATCHED. Retained4-proof crypto library unchanged; its completed17 tests were NOT rerun. Ordinary Python cold default-OFF child is source/test evidence, NOT live runtime proof.

`bash -n h2aw-future-owner-command.sh` PASS exit0; command contents NOT executed.
No other tests/scans/builds/SDK checks/CI/live operations repeated. Original owner dirty Handoff and untracked .firebaserc preserved; no pull/reset/force push/main change. GitHub commit messages [skip ci].

## ONE next separately approved H2AW runtime-only packet

Fresh explicit H2AW approval only; old H2AV approval is consumed. Scope:9 hash-pinned public GitHub source downloads + readonly old AV exact STOP/markers/source/H2AU4-proof revalidation + ONE offline Grype DB status<=180s/current local Docker info/image identity checks + conditional Mediator OFF-runtime(NO scan), then<=3 remaining Grype scans/OFF-runtimes. Existing local images/DB only;>=4GiB evidence space;4200s watchdog/5s final kill, unchanged output/report/resource/owned cleanup limits. Any mismatch, stale/invalid DB, timeout, existing/ambiguous runtime or partial scan => STOP, retain evidence, no retry/reset. Deadline interruption may leave an exactly owned container/partial evidence requiring review; no unrelated prune/delete.

NO OAuth/SDK/token-cache access/refresh, registry GET/pull/rebuild/push, DB update, Cloud/IAM/KMS/Firebase/Billing/deploy/production action. Local CPU/disk only, no new paid provider operations. Four H2AU manifests remain COMPLETE; current DB full validation/local images/Mediator runtime/3 scan-runtime results remain pending. No security/hosted/Step05 PASS.

ONE future hash-verified WSL-root command, only AFTER fresh approval, in existing OLDX-Ubuntu-24.04 terminal (**NOT EXECUTED**):

```bash
sudo bash <<'H2AW'
set -euo pipefail
test "$(id -u)" = 0
test -x /usr/bin/timeout
umask 077
for p in /root/.oldx-step05-h2aw-runtime-selective-continuation-once-20261129 /root/.oldx-step05-h2aw-runtime-local-readonly-preflight-once-20261129 /root/.oldx-step05-h2aw-runtime-image-evidence-20261129; do
  if test -e "$p" || test -L "$p"; then echo H2AW_STOP_EXISTING_ATTEMPT; exit 2; fi
done
task_dir=$(mktemp -d /root/oldx-h2aw-source-XXXXXXXX)
while read -r revision blob path; do
  mkdir -p "$(dirname "$task_dir/$path")"
  curl --disable --fail --silent --show-error --noproxy '*' --proto '=https' --tlsv1.2 --max-time 40 --max-redirs 0 --max-filesize 100000 --output "$task_dir/$path" "https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/$revision/$path"
  test "$(git hash-object "$task_dir/$path")" = "$blob"
done <<'PINS'
78635d07a8825b6365925d027268c924bdbbb2fd e049fe8b978e3276dccefe9966ce4f19d7310fde scripts/step05_h2aw_runtime_only_once_20261129.py
78635d07a8825b6365925d027268c924bdbbb2fd 8493df4d87fcccef68346b21690fcd32e5a3963e scripts/step05_h2aw_runtime_support.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d a925cf54e1d6691e9df4199aa683865d34e85810 scripts/step05_h2av_runtime_only_once_20261129.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d fcb17b10c9997d1f15e7bef23b47afca4efea83e scripts/step05_h2av_runtime_support.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d b7f7eb42ba4a72fb6959ca06e52cff55b3b30ae5 scripts/step05_h2ao_oci_identity.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d a448501a461709a8a5b842006c3ad27ae06f8541 scripts/step05_h2av_retained_proofs.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d b9b57daa9a5b5f0304afc9cfc758630793454c07 scripts/step05_h2am_acceptance_support.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d 3adfb06ca66d6175f089ea797df21ca767779cca scripts/step05_h2am_selective_acceptance_once_20261128.py
5719b1ecd0edf0e7f33fb4d0f27856fdfdc5cd3d c1cfcfa2f224e9a47dd6e896730c73e927b9b483 deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json
PINS
/usr/bin/timeout --signal=TERM --kill-after=5s 4200s /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -I -B "$task_dir/scripts/step05_h2aw_runtime_only_once_20261129.py" --owner-approved-h2aw-runtime-only-once
H2AW
```


## Consolidated engineering supersession — 29 Nov 2026

H2AW has now actually been CONSUMED: Mediator main exit1/OOMKilled=false, OFF-probe137, cleanup REMOVED; do not use the historical future command above. See [four-role implementation receipt](OLDX_STEP05_CONSOLIDATED_FOUR_ROLE_SOURCE_RECEIPT_2026-11-29.md) for38 NEW source cases, unchanged historic evidence, remaining actual-image blockers and ONE new candidate-only approval. This additive note preserves every earlier byte/receipt; it does not authorize execution or alter security HOLD.
