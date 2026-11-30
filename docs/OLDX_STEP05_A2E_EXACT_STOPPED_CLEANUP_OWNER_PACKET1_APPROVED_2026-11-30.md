# BAJUTO Step05 — Owner APPROVES ONLY Packet 1: exact stopped A2E probe cleanup (2026-11-30 IST)

On 30 November 2026 owner explicitly replied **"ha manjuri chhe"** to the prior assistant's question asking for **only Packet 1**. This is **not** approval for the separate Packet 2 (A2F Node/npm/source/Mediator/conditional builds) and is **not** an execution receipt.

## Exact independently verified GitHub basis

- Repository `yasminparmar087-ops/oldx-website`, branch `security-hardening-review`.
- Source commit `cde0e7d44507fbf44bc75ba054c7236e35289c95` independently matches branch HEAD at approval-record time; no source changes made during this approval.
- Exact script `scripts/step05-a2e-exact-stopped-cleanup-once.mjs`, Git blob `b5bd66e2b21967d79a17452a195fecb2d23b04c1`, LF SHA256 required `1a48eb6f5b8404f253890c3143956d724cd7f18d5a65e39ecdb2967ab432d4f7`; owner shell must check `sha256sum -c` before running.
- Verified `scripts/step05-stage-a2f-control.mjs` exact cleanup target and restrictions, and Issue #17 comment `7284962278` Packet 1.
- Exact **single** stopped A2E probe target full ID `98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275`. Original runtime local image ID `sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec`. Exact A2E attempt `27ad6a71db73b1fd42c8edfd`; name `/oldx-a2e-base-runtime-27ad6a71db73b1fd42c8edfd`; scope `oldx.stage-a2e.builder-only.mediator-first.v1`; role `base-runtime`; old run source revision `73ee3a2fa2a21e5d5ce1b001934e0599ada13ac0`.
- Canonical plan SHA256 `b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9`.
- Last owner read-only audit reported exact owned container `PRESENT_NOT_RUNNING`, verified 22 isolation conditions and actual `HostConfig.PortBindings={}`. That audit is not current cleanup-time state. The approved script must inspect exact ID immediately before and verify stopped, not paused/restarting/dead, exit0/OOMfalse, image/labels/isolation/command/resources and old private evidence before any removal.

## Approved boundaries

- One local native root WSL `OLDX-Ubuntu-24.04` command, **no sudo**; isolated fresh GitHub clone and source hash; only bounded local Docker context/info/exact-ID inspect and **exactly one non-force, no-volume, no-stop `docker container rm <full approved ID>`** after strict identity and state check. No other Docker containers or images may be altered.
- Exact Docker removal acknowledgement must match full ID, and a following exact-ID `docker container inspect` must prove absence. Persist root-private 0600 evidence, new exact cleanup marker `/root/.oldx-step05-a2e-stopped-cleanup-once-20261130` and summary. STOP on any ambiguity; do not reset marker or rerun after STOP/unknown acknowledgement or absence.
- All historical A2C/A2D/A2E markers, evidence, both verified pinned base images, owner dirty source and security scan receipts remain intact. No new Node container probes, npm install, image pulls/builds/scans, registry publication, Cloud/Firebase/IAM/KMS/billing/CI/deploy, CVE waiver or production activation.
- Owner-approved cleanup's success is **NOT claimed now**. Packet 2 A2F execution requires separate explicit owner approval *after* actual `REMOVED_ABSENCE_CONFIRMED`.

## ONE approved WSL Root command, pre-validated by GitHub source and Issue packet

From Windows CMD: `wsl -d OLDX-Ubuntu-24.04 -u root`. Once Linux `root@...` prompt is visible, paste this block, and do not append `sudo`:

```bash
bash <<'BAJUTO_EXACT_CLEANUP'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME-}" = 'OLDX-Ubuntu-24.04'
test ! -e /root/.oldx-step05-a2e-stopped-cleanup-once-20261130
test ! -L /root/.oldx-step05-a2e-stopped-cleanup-once-20261130

APPROVED_SHA='cde0e7d44507fbf44bc75ba054c7236e35289c95'
work=$(mktemp -d /root/oldx-a2f-approved-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '1a48eb6f5b8404f253890c3143956d724cd7f18d5a65e39ecdb2967ab432d4f7' 'scripts/step05-a2e-exact-stopped-cleanup-once.mjs' | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules \
  scripts/step05-a2e-exact-stopped-cleanup-once.mjs \
  --execute-exact-stopped-cleanup-once \
  --confirm-owner-exact-stopped-id \
  --container-id 98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275 \
  --plan-sha256 b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9 \
  --approved-source-sha "$APPROVED_SHA"
BAJUTO_EXACT_CLEANUP
```

Owner should share the final safe JSON screenshot only. If `STOP`, `STOP_NO_RETRY`, `UNKNOWN` or shell command failure, **do NOT retry**, clear a marker or manually cleanup. At most review source/private receipts read-only before another separate decision.

Status: Step05 ACTIVE; security/hosted G2/G4/G8 HOLD; production OFF/NO-GO.
