# BAJUTO Step05 — A2D one-time local pinned-base acquisition and Mediator-first execution APPROVED

Date: 2026-11-30 IST. User explicitly replied **"ha manjuri chhe"** to the separately presented A2D narrow owner consent request. This is approval for **one** bounded local execution, not proof it has run.

## Exact scope and pins

- Source SHA **`09361e6012d8112e1aa2b34f6d31d2e3ed2a714c`** on `security-hardening-review` was independently checked as remote HEAD at time of this approval. Exact source runner blob `232aba93169dcb810adf287b2cdad96a0ee8ae77` and receipt/Issue #17 comment `7281528389` were reopened. LF SHA256 expected for `scripts/step05-stage-a2d-once.mjs`: **`275ac15b0923791ce35d176521dcbc00f42814631035d98260af1bc7bf22f798`** (user command verifies it).
- Existing D:-backed root WSL `OLDX-Ubuntu-24.04`, **no sudo and no fragile old directory name**. Fresh isolated GitHub clone/read and code-freeze checks permitted; preserve owner's prior clones and dirty source.
- PASSIVE mandatory physical D:/native ext4/Docker root capacity and same-device/owner/daemon/Node/npm/source/proof checks, platform Docker Client+Server API>=1.49, clean native unix Docker only, no private credentials.
- **At most two** exact approved, immutable, anonymous PUBLIC, `linux/amd64` pinned image pulls **ONLY if exact named missing image is reported**, never arbitrary nonzero/error as absence; no mutable tag/fallback substitution:
  - runtime: `gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec`
  - builder: `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`.
- Verify Docker's image RepoDigest/index identity and local selected platform ID, then two constrained nonroot Node24>=12 probes, up to 2 isolated anonymous locked npm ci, 4 readonly network-none source checks, one local Mediator candidate build and complete OFF runtime check (health200/Product503, nonroot, isolation, SIGTERM0, OOM false, owned cleanup); only if Mediator FULL PASS continue Gateway, Backend, Reader in order. Stop immediately on unknown error, failed digest/Node/source/build/runtime or cleanup. No repeated operations. The local Docker CLI and daemon may internally retry transfers and killing a timed-out CLI may not guarantee daemon cancellation.
- New A2D marker `/root/.oldx-step05-stage-a2d-once-20261130` and private attempt directory. If marker **already exists**, STOP; NEVER remove or re-run. Existing A2C global marker is CONSUMED and must remain untouched, together with previous Stage A/H2A evidence and old images/proofs/scans. Bounded per-pull/per-build, overall admission budget and cleanup reserve as source receipt.
- **NO** registry/image push, Grype/SBOM scan, Cloud/Cloud Run/Google/Firebase/IAM/KMS/billing/CI deployment, production activation, or CVE/risk acceptance. Local downloads/CPU/disk only.
- A2D source-only40 distinct tests passed in Codex report, not independent built image proof. Actual D: free, Docker API, public digest availability, Node minor, Mediator and conditional3 runtime remain unknown until owner execution.
- This authorization records one local execution only. It does not claim success. Source SHA code-identical docs-only descendants are allowed through read-only ancestry+no-code-diff guards.

## One approved owner WSL Root command — never run with sudo

First from Windows CMD use `wsl -d OLDX-Ubuntu-24.04 -u root`. In **root Linux shell** paste:

```bash
bash <<'BAJUTO_A2D'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME-}" = OLDX-Ubuntu-24.04
test ! -e /root/.oldx-step05-stage-a2d-once-20261130
APPROVED_SHA='09361e6012d8112e1aa2b34f6d31d2e3ed2a714c'
work=$(mktemp -d /root/oldx-stage-a2d-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '275ac15b0923791ce35d176521dcbc00f42814631035d98260af1bc7bf22f798' scripts/step05-stage-a2d-once.mjs | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules scripts/step05-stage-a2d-once.mjs --execute-a2d-once --approve-at-most-two-exact-public-base-pulls --approve-two-base-probes-and-four-source-checks --approve-anonymous-locked-npm-and-mediator-first-builds --approved-source-sha "$APPROVED_SHA"
BAJUTO_A2D
```

Owner should share final safe JSON summary, not private raw Docker/PowerShell logs. If STOP, never rerun command, reset marker, manually prune, manually retag, manually pull or guess a fix; review exact summary/private receipt status first.

**Step05 ACTIVE; security/G2/G4/G8/hosted HOLD; production OFF/NO-GO.**
