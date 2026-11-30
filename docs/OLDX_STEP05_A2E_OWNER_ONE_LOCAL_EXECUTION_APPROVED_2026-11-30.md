# BAJUTO Step05 — Owner APPROVES exactly ONE A2E local execution

Date: 2026-11-30 IST. User explicitly replied **"ha manjuri chhe"** to the independent review's narrowly scoped request for ONE `A2E` guarded local run.

## Immutable approved source
- Repository: `yasminparmar087-ops/oldx-website`, branch `security-hardening-review`.
- Approved code SHA: `e19abeeb3dd955c45c1e37bb38cee7f58fd0db43`.
- Exact runner: `scripts/step05-stage-a2e-once.mjs`, Git blob `2c0a34959b1bdaf4ee1cf12d5697c9f3cbb58f9b`; expected LF SHA256 `55b5a866a8f5c76652050f46c8445373c45032c4f3df51b8fc0c8aef8f50e8a6`.
- GitHub branch HEAD, actual runner, source receipt and exact Issue #17 comment `7282685765` independently reopened before approval checkpoint. No source execution in ChatGPT.
- Prior `A2C` and `A2D` one-shot markers are CONSUMED, must remain untouched. Previous A2D achieved the exact Distroless runtime pull+Docker repository-digest validation; builder local inspect STOPped before any builder download, Node probe, npm/source check or candidate build.
- Owner's earlier safe classification `MISSING_OTHER_REFERENCE` does NOT prove full missing-image target. New A2E fail-closed strict saved-receipt alias discriminator `A2E_HISTORICAL_MISSING_TARGET_UNRESOLVED` may STOP **before A2E marker and Docker**, and must NOT be bypassed to force a download.

## Approval boundaries
ONE root WSL `OLDX-Ubuntu-24.04` Linux execution, no sudo, with fresh isolated root-only GitHub clone, source/runner pins, old proof hashes, marker/history verification, real physical D: and native-ext4/Docker storage, daemon/API/platform/pinned image identities. Reuse locally saved immutable Distroless runtime by exact original digest/local selected ID, **NO explicit runtime pull**.

Authorize at most **ONE** conditional anonymous public `linux/amd64` builder image download with exact `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`, and only after strict historical target, cache and other guards PASS. If locally verified under an exact approved digest, skip download. Conditional BuildKit exact pinned metadata/layer and isolated locked npm anonymous network reads are in scope; no mutable tag or digest replacement, private registry/login, image push, Grype/SBOM, registry publication, Cloud/Firebase/Cloud Run/IAM/KMS/billing/CI/deployment, production or CVE acceptance.

After both bases pass two nonroot Node24>=12 probes, two locked isolated npm preparations and four readonly network-none source checks, permit ONE Mediator candidate build plus full default-OFF health200/Product503/nonroot/network isolation/SIGTERM0/OOM=false/owned cleanup. Only after full Mediator PASS, conditional Gateway then Backend then Reader, sequential stop-on-failure. Strict fresh 24GiB physical D/native Docker admission floor, 10min max pull, 20min each build, 100min overall with cleanup reserve. Daemon may internally retry; CLI timeout alone does not prove cancellation. All old markers, receipts, images, scans and dirty source preserved. New A2E exclusive marker `/root/.oldx-step05-stage-a2e-once-20261130`; if EXISTS STOP—never remove or retry the used run.

Source-only 71 new offline tests PASS per Codex receipt; actual Docker image, Node versions, Mediator runtime, new-image security and hosted acceptance still UNVERIFIED. This document is OWNER APPROVAL, **not execution success**.

## One approved WSL Root command (NO sudo, no prior owner directory)
From Windows CMD open: `wsl -d OLDX-Ubuntu-24.04 -u root`; at Linux root prompt run:

```bash
bash <<'BAJUTO_A2E'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME-}" = OLDX-Ubuntu-24.04
test ! -e /root/.oldx-step05-stage-a2e-once-20261130
APPROVED_SHA='e19abeeb3dd955c45c1e37bb38cee7f58fd0db43'
work=$(mktemp -d /root/oldx-stage-a2e-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '55b5a866a8f5c76652050f46c8445373c45032c4f3df51b8fc0c8aef8f50e8a6' scripts/step05-stage-a2e-once.mjs | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules scripts/step05-stage-a2e-once.mjs --execute-a2e-once --approve-one-exact-builder-pull-and-runtime-reuse --approve-two-base-probes-and-four-source-checks --approve-anonymous-locked-npm-and-mediator-first-builds --approved-source-sha "$APPROVED_SHA"
BAJUTO_A2E
```

If any check or runner returns STOP, save final safe JSON/screenshot; do NOT rerun, clear a marker, manually pull/build/tag/prune, or delete private evidence. No claim of live A2E PASS or Step05 DONE until actual observed receipts.

**Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF/NO-GO.**
