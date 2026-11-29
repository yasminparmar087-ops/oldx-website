# BAJUTO Step05 — Stage A owner APPROVED: all four local candidate builds + OFF smoke

Date: 2026-11-29 ~21:42 IST. Owner explicitly replied **"ha manjuri chhe"** to the Stage A request for all-four local Linux/AMD64 Docker candidates and OFF-only startup/HTTP 200+503/SIGTERM/isolation smoke. The owner previously explicitly required D: and supplied verified output `D: 60G free`, `OLDX-Ubuntu-24.04` registered on **D:**. WSL `/root` and local Docker `/var/lib/docker` are on the same distro's native Linux filesystem; no migration needed. Original source-only engineer work frozen at `e1df69f822f98b45666628a6c1a13ed3e33a5e21`, runner `scripts/step05-four-role-candidate-once.mjs` expected LF SHA256 `06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61`. The GitHub public exact source blob was reopened and the associated canonical receipt and script reviewed before approval. Current branch has advanced with documentation-only commits; **DO NOT** use old `clone --depth 1` + branch-HEAD check or change frozen source pin.

## One narrowly scoped authorization

- A fresh **private clone under /root only**, from `security-hardening-review`, that checks out the exact FROZEN source commit on a local, clean branch of that same name. No owner checkout reset and no branch push. The temporary clone's own branch can be repointed freely; no existing user work/dirty files touched. Source exact SHA and runner SHA256 must both match before local build.
- ONE new candidate image build, one OFF-only Docker smoke/runtime each for Mediator, Gateway, Backend, Reader. All four via **single** hard-OFF, one-shot source runner; its own marker `/root/oldx-four-role-consolidated-candidates-20261129.marker` and private evidence directory, no rerun/restart/marker deletion.
- Pinned anonymous public Node/distroless base and locked npm package reads if cache misses (BuildKit may read anonymous base metadata despite `--pull=false`), existing local WSL/Docker/Node tools only. Strict empty Docker auth config, local Unix socket, no unintended network in OFF runtime, nonroot65532, read-only, network-none, memory 768m, CPU1, PID128, SIGTERM6s and exact-owned container cleanup. At most 20min per image build, no automatic retries. No new CLOUD expenses from this local-only stage.
- Preflight conservative >=24GiB available on BOTH `/root` and Docker data paths, additionally independently check the **backing D: volume >=24GiB** before source clone (prevents virtual WSL filesystem overcommit). Current user screenshot D: ~60G; size could change, hence fresh check. Keep temporary artifacts, old images and old receipts intact. A forced build-client termination may leave Docker daemon work; STOP/review rather than blind retry.
- **NOT APPROVED**: private registry push, actual image Grype/SBOM scan, Firebase/Auth/IAM/KMS/Cloud Run/Billing writes, production enablement, CVE acceptance or historic Mediator scan repetition. Do not reuse OLD immutable manifest proof as NEW candidate digest proof. Subsequent Stage B requires fresh digest-specific approval.

## Frozen-source bootstrap (A only, authorized once, WSL root)

The canonical future command in original receipt relied on current HEAD, which has since moved. **This updated wrapper is essential**: shallow clone with enough history (32 commits), then `git switch -C` to the old **exact immutable source commit within the NEW temporary clone ONLY**. This is a local fresh clone, NOT the user's dirty checkout, not a remote force-push. Test of this Git operation against a synthetic multi-commit local repository completed with original SHA, current branch `security-hardening-review`, clean worktree. No WSL Docker build or GH clone was run by assistant.

```bash
sudo bash <<'BAJUTO_STAGE_A'
set -euo pipefail
umask 077
test "$(id -u)" = 0
test -x /root/oldx-tools/node-v24.22.3-linux-x64/bin/node
df -P -B1 /mnt/d | awk 'NR==2 {exit ($4 >= 25769803776 ? 0 : 1)}' || { echo "STOP_D_DRIVE_BELOW_24_GIB"; exit 2; }
APPROVED_SHA='e1df69f822f98b45666628a6c1a13ed3e33a5e21'
work=$(mktemp -d /root/oldx-four-role-source-XXXXXXXX)
git -c core.hooksPath=/dev/null -c credential.helper= clone --no-checkout --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git -c core.hooksPath=/dev/null switch -C security-hardening-review "$APPROVED_SHA"
test "$(git rev-parse HEAD)" = "$APPROVED_SHA"
test "$(git branch --show-current)" = "security-hardening-review"
test -z "$(git status --porcelain)"
printf '%s  %s\n' '06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61' 'scripts/step05-four-role-candidate-once.mjs' | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules scripts/step05-four-role-candidate-once.mjs --execute-local-candidates-once --approve-pinned-base-and-locked-npm-reads --expected-revision "$APPROVED_SHA"
BAJUTO_STAGE_A
```

No stdout has been observed yet for the real owner-side A execution. Only after owner runs it should one report summarize the explicit outcome and four role results; generic console `STOP` must be inspected through safe private receipt without retries. Do not claim any new image already built or that source-only 38/38 PASS certifies real Docker startup.

Current: Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO.
