# BAJUTO Step05 — owner approves ONE corrected A2C local mediator-first run, 2026-11-30

Owner explicitly replied **"ha manjuri chhe"** to the request for exactly ONE corrected-source A2C local execution using current source commit `5c89b88e2838d0dc2a35642fd87fe097d310ba01` on branch `security-hardening-review`.

## Verification and boundaries

Before recording this consent, independently checked the exact GitHub branch HEAD at the approved source SHA, fetched `scripts/step05-stage-a2c-once.mjs` Git blob `2129c9a375b194f660382fe5757497f5f0159466`, the actual approved runner's main entry/scope and marker line 29/46, updated receipt, and Issue #17 comment `7280768440`. Runner LF SHA256 from frozen source receipt `9db592f05cc2fae38361e88b1005a2618e9eb3125b5394d119f7ca2d10af99e4`; the owner's command must verify this exact digest using `sha256sum -c` before running.

Owner's last live D: read-only check returned 59 GiB free/92 total, Windows interop stderr was nonempty. Latest code corrects the blanket stderr veto using schema-valid exactly-one stdout JSON, original drive/root/physical checks, process complete and nonfatal stderr policy. 72 new offline cases reported PASS. The corrected *actual* storage subprocess, cached Docker bases/Node24 versions, native ext4/Docker free space, and Mediator image/runtime still NOT RUN/NOT VERIFIED. Old first Stage A cause UNKNOWN.

**Exact authorization only in existing D:-backed WSL Linux root:**
- Clone exact source into fresh separate root-only temp checkout (preserve owner's checkout). Check approved SHA ancestor and no code drift, clean tree and exact runner hash.
- Passive local source/tool/proof/storage and local Docker daemon checks, 2 cached pinned base version probes (no pull fallback), 2 anonymous isolated locked npm ci (Mediator/Backend), 4 readonly network-none source-import image checks.
- One local Linux/amd64 Mediator candidate image build with private bounded plain logs and OFF health200/Product503, nonroot 65532, network none, read-only, SIGTERM0/OOM=false, exact owned cleanup. **Only after full Mediator PASS** sequential Gateway, Backend, Reader build and OFF-smoke under the same one-shot batch. Any unknown/failure STOP immediately. Node24 minor>=12, D:physical and native/Docker free >=24GiB, 100min admission and20min per-build+cleanup-reserve admission unchanged.
- Public GitHub clone/read, public pinned-base BuildKit metadata and anonymous locked npm package reads as necessary, CPU/D: storage only. **NO** image push, Grype, SBOM, registry publication/manual manifest GET, Cloud/GCP/Firebase/IAM/KMS/CI/deployment/billing operations, production or CVE acceptance. All historical markers, four H2AU immutable manifests and old Mediator scan preserved unchanged. Old A2 runner remains blocked, old Stage A consumed.
- A2C marker `/root/.oldx-step05-stage-a2c-once-20261129` is still a one-shot: existence means STOP, NEVER clear and retry. Earlier owner screenshot showed marker ABSENT only at a prior point-in-time. This is not proof marker remains absent now. One fresh clone only; no old source runner flags or sudo to prevent WSL environment loss.
- This approval records owner intent, **not** execution or live success.

## Single root WSL owner command (not Windows CMD; NO sudo)

```bash
bash <<'BAJUTO_A2C'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME-}" = OLDX-Ubuntu-24.04
test ! -e /root/.oldx-step05-stage-a2c-once-20261129
APPROVED_SHA='5c89b88e2838d0dc2a35642fd87fe097d310ba01'
work=$(mktemp -d /root/oldx-stage-a2c-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '9db592f05cc2fae38361e88b1005a2618e9eb3125b5394d119f7ca2d10af99e4' scripts/step05-stage-a2c-once.mjs | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules scripts/step05-stage-a2c-once.mjs --execute-a2c-once --approve-two-base-probes-and-four-source-checks --approve-anonymous-locked-npm-and-pinned-build-reads --approved-source-sha "$APPROVED_SHA"
BAJUTO_A2C
```

This command does NOT itself produce any claim about live success. Owner should share the terminal's final bounded result; no retry or marker removal after STOP, regardless of where it stops. No old output or tests re-run for this approval.

Current: Step05 ACTIVE, security/G2/G4/G8/hosted HOLD, production OFF/NO-GO.
