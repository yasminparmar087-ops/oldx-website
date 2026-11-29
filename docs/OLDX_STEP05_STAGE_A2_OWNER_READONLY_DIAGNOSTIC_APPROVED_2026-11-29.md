# BAJUTO Step05 — Owner approves ONE Stage A2 read-only old build-receipt classification

Date: 2026-11-29 ~22:36 IST. Review branch `security-hardening-review`. Owner replied **"ha manjuri chhe"** explicitly to the immediately preceding single request: read ONLY the already-stored four Stage A local build receipts, run the approved safe classifier, and report fixed, bounded structured diagnostic codes.

The source checkpoint `eb928a39df6037c9c95a6d3612ac8beb9e6b26d6` was confirmed as current branch HEAD at approval verification; canonical source receipt `docs/OLDX_STEP05_STAGE_A2_SOURCE_CORRECTION_RECEIPT_2026-11-29.md`. The fixed `scripts/step05-four-role-stage-a2-once.mjs` blob `57c7831324bdbc5adca0e7d806257c7007aa59e5` and read-only classifier `scripts/step05-stage-a-build-receipts.mjs` blob `209a0cd5eb79b6484b856b39e47fb4872dfbdf57` were independently fetched from this exact commit. Previously documented pin SHA256: runner `d1b3fa9a2cce1c7afd8aa1645d33674b596b8cb127aec92113d30e9905d73bef`, reader `fafd0e60ffb3766afe54841ad1f81a479023cb1a708f8761e42030c86b804f67`; the owner-side command verifies them using `sha256sum -c` before running.

## Exact scope

- Fresh temporary source clone under `/root` from public GitHub `security-hardening-review`, ancestry and no non-document code drift, clean source tree and hash verification.
- Node24.22.3 with the **sole** `--inspect-existing-stage-a-read-only` flag. The runner uses `inspectStageA()` only and does not call its `main()` candidate builder; `A2_EXECUTION_RELEASED=false` remains unchanged.
- Read-only root-owned locked existing old Stage A marker, pinned parent summary SHA `123a70082077ceda4ee37b4c02f2333e7d62dd311b283f6d5f1317d345fb181c`, and 4 private per-role BUILD receipts. Print only safe classification enums, counts, numeric Node version and one report checksum. The old private role receipts lack independent historical hashes; this is a clearly stated limitation.
- The sole filesystem writes are temporary new clone/source files; NO writes to old receipts, markers or images. NO Docker build, pull, scan, image push, SDK, credentials, Firebase/Cloud/IAM/Billing, production, Grype or cleanup. Existing candidate script A2 remains default-OFF and is not released by this approval.
- **STOP on source-hash drift/role mismatch/unclear private evidence.** One approved attempt, no blind retries, no old Stage A replay.

## Owner command (one-shot, WSL root)

```bash
set -euo pipefail
test "$(id -u)" = 0
APPROVED_SHA='eb928a39df6037c9c95a6d3612ac8beb9e6b26d6'
work=$(mktemp -d /root/oldx-stage-a2-source-XXXXXXXX)
git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work"
cd "$work"
git merge-base --is-ancestor "$APPROVED_SHA" HEAD
git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment
test -z "$(git status --porcelain)"
printf '%s  %s\n' \
  'd1b3fa9a2cce1c7afd8aa1645d33674b596b8cb127aec92113d30e9905d73bef' 'scripts/step05-four-role-stage-a2-once.mjs' \
  'fafd0e60ffb3766afe54841ad1f81a479023cb1a708f8761e42030c86b804f67' 'scripts/step05-stage-a-build-receipts.mjs' | sha256sum -c -
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node scripts/step05-four-role-stage-a2-once.mjs --inspect-existing-stage-a-read-only
```

Interpretation: `STRUCTURED_GATE_FAILURE` provides a safe category and stage for further source analysis; `STRUCTURED_GATE_REPORT_NOT_RETAINED` or `EXACT_REASON_LOST_BY_OLD_CATCH` does NOT determine the root cause and leaves A2 builds blocked. Production OFF, security HOLD, Step05 ACTIVE. No actual user-side receipt classification yet evidenced in this approval document.
