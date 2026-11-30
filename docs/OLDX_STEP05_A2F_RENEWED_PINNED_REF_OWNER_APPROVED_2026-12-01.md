# BAJUTO Step05 — New owner approval for ONE source-pinned renewed A2F local execution

**Date:** 1 Dec 2026 (IST). The owner explicitly answered **"ha manjuri chhe"** to the separate request to run the corrected A2F pipeline **ONCE** on commit `feda69fd2f671e776e7c5c438c67e2b58aa6984e`. This is **approval, NOT an execution result**.

## Frozen verified source and history

- Repo `yasminparmar087-ops/oldx-website`, branch `security-hardening-review`; exact remote branch HEAD was independently rechecked as `feda69fd2f671e776e7c5c438c67e2b58aa6984e` before saving this approval. Code remains frozen at that SHA; approval documentation added afterwards may move HEAD without altering application code.
- Original GitHub Issue #17 packet: https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7288764636 . Original source receipt: `docs/OLDX_STEP05_A2F_PINNED_REFERENCE_SOURCE_RECEIPT_2026-12-01.md`.
- Re-fetched exact runner `scripts/step05-stage-a2f-once.mjs`, Git blob `c21caeea66be3f7e8bbafed0644c7287b866107e`, LF sha256 `bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5`; same runner filename/hash as previous cde0e7 version but its imported execution code differs and is covered by **this new SHA code freeze**.
- Previous owner one-shot Packet1 exact A2E stopped container cleanup: `REMOVED_ABSENCE_CONFIRMED`. Prior A2F failure happened in marker-free preflight before A2F marker was claimed. Latest owner read-only proof found A2F marker **ABSENT**, exact cached Builder `repo@sha256` available `linux/amd64` with historical ID/RepoDigest match, whereas lookup by bare saved image ID returns NOT_FOUND. Corrected source now uses pinned immutable references for all applicable preflight/post-marker/node/source/before-build checks, and retains saved ID as identity proof. Source-only 30/30 focused offline tests PASS as reported by Codex. Actual A2F with corrected source **NOT RUN** yet.

## Exact permission boundaries

**ONE** self-contained owner-run root Linux `OLDX-Ubuntu-24.04` local command with fresh isolated GitHub clone, clean SHA and script hash. A2F automatically performs the existing fresh **marker-free** read-only preflight first: prior cleanup marker/proof/absent old container, source/tool hashes, previous 4 manifest proofs, local Docker/daemon/API, physical Windows D:/Linux ext4/Docker >24GiB, exact cached runtime & builder immutable pinned `repo@sha256` plus expected selected image ID, all-four source static audit. If STOP, do not claim READY.

Only if preflight READY, A2F may claim its **still-unused** one-shot marker `/root/.oldx-step05-stage-a2f-once-20261130`, perform two nonroot isolated Node24>=12 base probes (`--pull=never`, `linux/amd64`, exact previously approved refs/expected IDs), two anonymous isolated locked npm preparations, four default-OFF/read-only/network-none source imports, one Mediator local linux/amd64 candidate Docker build and OFF runtime/health200/Product503/SIGTERM/OOM/ownership/cleanup check, and **only after complete Mediator PASS** Gateway then Backend then Reader conditional builds/smokes/cleanup with strict first-failure STOP. BuildKit may access pinned anonymous base metadata/layers, locked npm may use public network. No deliberate base image pull/retag, no old one-shot replay.

**NOT APPROVED:** reset/remove any historical A2C/A2D/A2E/cleanup marker, repeat prior cleanup, manually Docker prune/pull/tag/rm, Grype/SBOM/image or registry push/publication, Cloud/GCP/Firebase/IAM/KMS/billing/CI/deploy, production live activation, CVE waiver or final security acceptance. Preserve historical receipts, scans, proof markers, cached images and owner dirty source. STOP/unknown cleanup or after-marker failure => **NO RETRY** and do not clear markers; request stage-specific safe receipt review. Subprocess/build timeouts do not guarantee daemon-side cancellation.

## Single approved WSL Root command — execute only once

First in Windows CMD `wsl -d OLDX-Ubuntu-24.04 -u root`. Once Linux `root@...` prompt appears, paste this block (NO sudo):

```bash
bash <<'BAJUTO_RENEWED_A2F'
set -euo pipefail
umask 077
test "$(id -u)" -eq 0
test "${WSL_DISTRO_NAME-}" = OLDX-Ubuntu-24.04
test ! -e /root/.oldx-step05-stage-a2f-once-20261130
test ! -L /root/.oldx-step05-stage-a2f-once-20261130

APPROVED_SHA='feda69fd2f671e776e7c5c438c67e2b58aa6984e'
work=$(mktemp -d /root/oldx-a2f-pinned-source-XXXXXXXX)

git -c core.hooksPath=/dev/null clone \
  --single-branch --branch security-hardening-review --depth 32 \
  https://github.com/yasminparmar087-ops/oldx-website.git "$work"

cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- \
  scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"

printf '%s  %s\n' \
  'bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5' \
  'scripts/step05-stage-a2f-once.mjs' | sha256sum -c -

/root/oldx-tools/node-v24.22.3-linux-x64/bin/node \
  --experimental-vm-modules \
  scripts/step05-stage-a2f-once.mjs \
  --execute-a2f-once \
  --approve-two-base-probes-and-four-source-checks \
  --approve-locked-npm-and-mediator-first-builds \
  --approved-source-sha "$APPROVED_SHA"

BAJUTO_RENEWED_A2F
```

User should share terminal final safe JSON screenshot. Owner WSL preflight STOP remains non-mutating/marker-free, but **do not blindly rerun**, review exact cause first. After marker claimed NO rerun/reset. The new input does not guarantee actual Docker node/import/build success; read evidence.

Status: **Step05 ACTIVE · Security G2/G4/G8/hosted HOLD · Production OFF/NO-GO**.
