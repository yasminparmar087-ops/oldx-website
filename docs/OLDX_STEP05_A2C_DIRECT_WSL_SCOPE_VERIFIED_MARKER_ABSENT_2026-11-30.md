# BAJUTO Step05 — A2C WSL environment verified PASS, marker absent; use existing frozen clone without sudo

Date: 2026-11-30 ~00:08 IST. User ran ONE read-only direct Windows CMD command:
`wsl -d OLDX-Ubuntu-24.04 -u root -- /root/oldx-tools/node-v24.22.3-linux-x64/bin/node -e "..."`.

**Actual stdout (from screenshot)**:
```json
{"platform":"linux","arch":"x64","uid":0,"node":"24.22.3","distro":"OLDX-Ubuntu-24.04","a2cMarker":"ABSENT"}
```

This directly confirms all five `scripts/step05-stage-a2c-once.mjs` line 26 scope predicates PASS when Node is invoked in a direct root WSL session. The prior `A2C_LOCAL_WSL_NODE_SCOPE` STOP via `sudo bash <<'BAJUTO_A2C'` is thus specific to the **previous launch context**. `sudo` stripping `WSL_DISTRO_NAME` is plausible, **not independently proven** because previous process env wasn't captured. As line 26 STOP occurred before its marker check/claim and the owner verified the A2C marker ABSENT, this attempt did not consume the intended A2C one-shot execution. No Docker/npm/base probes/builds proven attempted; no pre-existing evidence deletion.

## Owner-approved continuation — the SAME already-approved A2C local scope, no scope expansion

Owner authorization recorded in `docs/OLDX_STEP05_STAGE_A2C_OWNER_ONE_LOCAL_EXECUTION_APPROVED_2026-11-30.md`, exact approved source `1b8e56bcc289057ef059cfbe02a4de4560786ec4`, runner LF SHA256 `3ee0aea0c0c5eeda653a70fbba82c686efc45e158b69da95f49255031dcbfcbd`, new docs-only branch head previously `49c82077c79dcb35349df9b6d75ab30d0feae72e`. Reuse existing fresh private clone `/root/oldx-stage-a2c-source-<owner mktemp suffix>` from previous STOP; no need to clone again. Require exactly ONE matching clone root before use; clean review branch, approved ancestor, no code drift, runner exact hash, absent marker, native WSL environment and Node version. Stop if any unknown. Do NOT reset any clone, delete marker, prune, or re-run consumed Stage A/A2/H2AW.

From Windows CMD:
```cmd
wsl -d OLDX-Ubuntu-24.04 -u root
```
From resulting **Linux root prompt**, without sudo:
```bash
set -euo pipefail
shopt -s nullglob
dirs=(/root/oldx-stage-a2c-source-*)
test "${#dirs[@]}" -eq 1
cd "${dirs[0]}"
APPROVED_SHA='1b8e56bcc289057ef059cfbe02a4de4560786ec4'
test "$(id -u)" -eq 0
test "${WSL_DISTRO_NAME-}" = 'OLDX-Ubuntu-24.04'
test ! -e /root/.oldx-step05-stage-a2c-once-20261129
test "$(git branch --show-current)" = security-hardening-review
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json
test -z "$(git -c core.fsmonitor=false status --porcelain)"
printf '%s  %s\n' '3ee0aea0c0c5eeda653a70fbba82c686efc45e158b69da95f49255031dcbfcbd' scripts/step05-stage-a2c-once.mjs | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules scripts/step05-stage-a2c-once.mjs --execute-a2c-once --approve-two-base-probes-and-four-source-checks --approve-anonymous-locked-npm-and-pinned-build-reads --approved-source-sha "$APPROVED_SHA"
```

This is NOT a new authorization for Docker scans/registry push/Cloud, and it DOES NOT erase or repeat any consumed one-shot. It is the first actual intended A2C local execution after a fail-closed pre-marker Windows/WSL environment mismatch. Once marker is created, any STOP is consumed: no retry without analyzing evidence. A2C runner is intentionally fail-closed on real cached base version/identity, physical D: free, npm/Docker inputs. A successful source hash is not evidence of actual image runtime PASS.

Status Step05 ACTIVE, security/hosted HOLD, production OFF/NO-GO.
