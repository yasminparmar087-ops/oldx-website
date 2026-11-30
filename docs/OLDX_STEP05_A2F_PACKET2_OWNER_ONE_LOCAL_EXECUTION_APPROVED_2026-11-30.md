# BAJUTO Step 05 — Owner approves Packet 2 ONLY: one guarded A2F local execution

Date: 2026-11-30 IST. The owner explicitly replied **"ha manjuri chhe"** to the separate A2F **Packet 2** request after reporting the previously approved exact stopped A2E container cleanup as `REMOVED_ABSENCE_CONFIRMED`. This is NOT evidence that A2F has been executed.

## Grounded source / approval

- Repository `yasminparmar087-ops/oldx-website`, `security-hardening-review`.
- Exact approved **CODE** commit `cde0e7d44507fbf44bc75ba054c7236e35289c95`, still an ancestor of the last verified remote HEAD `3d8e635bc81d617c1a95f67340127364d316e1bf` (subsequent changes docs-only).
- Exact runner `scripts/step05-stage-a2f-once.mjs` Git blob `c21caeea66be3f7e8bbafed0644c7287b866107e`, pinned LF SHA256 `bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5`; command verifies hash with `sha256sum -c`.
- Reopened at exact approved source: `scripts/step05-stage-a2f-control.mjs`, A2F runner, `docs/OLDX_STEP05_STAGE_A2F_SOURCE_REPAIR_RECEIPT_2026-11-30.md`; and original Packet2 scope/command in Issue #17 comment `7284962278`. No source change during this owner consent.
- Prior owner actual WSL screenshot output for Packet1: `status=REMOVED_ABSENCE_CONFIRMED`, scope `oldx.a2e.exact-stopped-cleanup.v1`, exact cleanup plan SHA `b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9`, production OFF/security HOLD; archived in `docs/OLDX_STEP05_A2E_EXACT_CLEANUP_CONFIRMED_NEXT_A2F_GATE_2026-11-30.md`. A2F must still independently revalidate cleanup marker, summary, rm acknowledgement and absence proof before its own marker.

## Exactly authorized local scope

ONE root Linux WSL `OLDX-Ubuntu-24.04` guarded execution. Fresh isolated source clone and hash check; **no sudo**; no guessed old folder. A2F automatically runs a **fresh marker-free read-only preflight first** that requires exact prior owner cleanup proof + absence, clean approved source/locked tools/old manifest proof snapshots, Windows D: physical >=24GiB and native Linux/Docker space, Docker daemon/API, two already locally verified pinned Docker base IDs+RepoDigests/platform, four-role static source/import/COPY/lock/OFF audit. If preflight fails, STOP before new A2F one-shot marker. Do not separately rerun the duplicate preflight.

Only after preflight READY may one A2F marker `/root/.oldx-step05-stage-a2f-once-20261130` be claimed and the bounded local batch continue:
1. Two actual nonroot Node24>=12 isolated base probes, strict isolation and exact cleanup.
2. Up to two anonymous isolated locked npm dependency preparations, four isolated read-only network-none source-import checks.
3. One new linux/amd64 **Mediator FIRST** local image build plus default-OFF HTTP health200/Product503, no privilege/network exposure/nonroot, SIGTERM0/OOM false and exact owned cleanup PASS.
4. **Only if Mediator complete PASS including owned cleanup** execute Gateway, Backend, Reader sequentially with same controls; stop at first error/ambiguity.
5. Strict build/pull admission and time/resource bounds preserved; existing approved pinned runtime+builder images reused without explicit base pull or retag. Docker BuildKit can still obtain anonymous exact-pinned metadata/layers; locked npm reads may use public network. The 24GiB preflight floor does not guarantee peak disk. CLI timeout does not establish daemon-side cancellation; retain evidence and STOP/no retry.

**Not authorized:** clearing/replaying any old A2C/A2D/A2E/Packet1 marker, rerunning old historical scans/builds, manual Docker prune/pull/tag/cleanup, new image Grype/SBOM, private/OCI registry push/publication, Cloud/GCP/Firebase/IAM/KMS/Billing/CI/deployment, production activation or risk waiver. Preserve historical four-pinned manifest proofs, old Mediator findings and all owner dirty/untracked work.

This is owner approval, **not** runtime success. After A2F STOP, do not rerun, remove markers or guess; review final bounded JSON/private evidence.

## ONE WSL Root command (hash/source-pinned, no duplicate preflight)

Open from Windows CMD:
```bat
wsl -d OLDX-Ubuntu-24.04 -u root
```

At the Linux `root@...` prompt paste **once**:

```bash
bash <<'BAJUTO_A2F'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME-}" = 'OLDX-Ubuntu-24.04'
test ! -e /root/.oldx-step05-stage-a2f-once-20261130
test ! -L /root/.oldx-step05-stage-a2f-once-20261130
APPROVED_SHA='cde0e7d44507fbf44bc75ba054c7236e35289c95'
work=$(mktemp -d /root/oldx-a2f-approved-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' 'bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5' 'scripts/step05-stage-a2f-once.mjs' | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node \
  --experimental-vm-modules \
  'scripts/step05-stage-a2f-once.mjs' \
  --execute-a2f-once \
  --approve-two-base-probes-and-four-source-checks \
  --approve-locked-npm-and-mediator-first-builds \
  --approved-source-sha "$APPROVED_SHA"
BAJUTO_A2F
```

**Step 05 ACTIVE · Security/hosted HOLD · Production OFF/NO-GO.**
