# BAJUTO Step 05 — One owner-approved A2C local canary and conditional four-role batch

Date: 2026-11-30 IST. Repository `yasminparmar087-ops/oldx-website`, branch `security-hardening-review`.

**Owner explicitly replied `ha manjuri chhe` to the request for ONE A2C full guarded local execution**, as described in `docs/OLDX_STEP05_STAGE_A2C_CANARY_SOURCE_RECEIPT_2026-11-29.md` and GitHub Issue #17 comment `7260532784`. This consent is NOT authorization for any other consumed old Stage A/A2/H2AW execution, registry push, scan, cloud or production write.

Exact source SHA checked on GitHub before this checkpoint:
`1b8e56bcc289057ef059cfbe02a4de4560786ec4`. Exact A2C runner Git blob:
`55320199bdba57e73c02bedc81f51f7d73d86cec`; expected source LF SHA256:
`3ee0aea0c0c5eeda653a70fbba82c686efc45e158b69da95f49255031dcbfcbd`. The owner's WSL command verifies file SHA256 itself before runtime. Code-identical documentation descendant commits are permitted by source ancestry and code-diff guards.

## EXACT authorization, once, in existing D:-backed OLDX-Ubuntu-24.04 WSL

- Fresh private source clone only (no reset/force-push of owner dirty checkout), same clean security-hardening-review and approved code SHA, full runner integrity/Node/npm byte identity.
- Passive source, historical four pinned manifest proof (H2AU) reads/checks, Windows D: physical >=24 GiB, Linux/Docker >=24 GiB, Docker daemon/platform/native socket, isolated credentials and local cached pinned base IDs/provenance checks.
- At most TWO local Docker **cached-base** nonroot version probes, strict actual Node24 minor >=12; no pull fallback.
- TWO isolated locked anonymous npm installs (Mediator/Backend), FOUR readonly no-network OFF source-image checks under pinned local image, with owner-scoped cleanup.
- ONE Mediator local linux/amd64 candidate build with private capped `--progress=plain` logs and OFF-only runtime/isolation/200-health/503-product/SIGTERM-cleanup. If any failure STOP immediately and retain private evidence; NO automatic repeat. Only if Mediator full PASS including owned cleanup, conditional sequential Gateway, Backend and Reader builds+OFF runtimes under the **same bounded one-shot approved command**.
- Scope: maximum 10 sequential owned containers, <=20 min build cap each and global 100 min admission cap with cleanup reserve, no deletion of unrelated Docker data. Windows D: current physical free must be rechecked; older screenshot 60 GB was not a guarantee of current state.
- Public GitHub clone/read, pinned anonymous base metadata and locked npm registry reads ONLY where necessary; no Docker pull fallback, no private registry push, Grype scan, SBOM, OCI publish, Firebase/Cloud Run/IAM/KMS/Billing/deploy, CVE waiver or production activation.
- Preserve all old one-shot markers, H2AU four old manifest proofs, historic Mediator Grype 57/18HIGH/0Critical, and local dirty work. Newly derived local image IDs are NOT approved/published OCI child proofs.
- Stage A2C has NOT been executed by the assistant. The user must run the exact code-pinned WSL command once and supply its final bounded summary. A STOP or unknown cleanup requires evidence assessment, NOT rerun/marker deletion.

## Exact owner-paste WSL Root command

```bash
sudo bash <<'BAJUTO_A2C'
set -euo pipefail
test "$(id -u)" = 0
APPROVED_SHA='1b8e56bcc289057ef059cfbe02a4de4560786ec4'
work=$(mktemp -d /root/oldx-stage-a2c-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '3ee0aea0c0c5eeda653a70fbba82c686efc45e158b69da95f49255031dcbfcbd' 'scripts/step05-stage-a2c-once.mjs' | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules 'scripts/step05-stage-a2c-once.mjs' --execute-a2c-once --approve-two-base-probes-and-four-source-checks --approve-anonymous-locked-npm-and-pinned-build-reads --approved-source-sha "$APPROVED_SHA"
BAJUTO_A2C
```

Status Step 05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO. Codex's 36/36 PASS are source-only / synthetic Docker transport evidence, not actual live canary success.
