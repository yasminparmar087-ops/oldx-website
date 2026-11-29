# BAJUTO Step05 — Four-role candidate capacity admission: WSL + Docker root verified, Windows host still to check

Date: 2026-11-29 ~21:26 IST. Source branch `security-hardening-review`; current unmodified consolidated source HEAD `e1df69f822f98b45666628a6c1a13ed3e33a5e21`.

Owner read-only WSL root screenshot captured the following **actual** output:

```
=== WSL STORAGE ===
Filesystem  Size  Used  Avail  Use%  Mounted on
/dev/sdd    1007G 28G   929G   3%    /

=== DOCKER STORAGE ===
Filesystem  Size  Used  Avail  Use%  Mounted on
/dev/sdd    1007G 28G   929G   3%    /var/lib/docker
=== CHECK COMPLETE - NO BUILDS ===
```

Conclusions: BOTH `/root` and the Docker RootDir filesystem report **929G available** and therefore pass H2AX consolidated candidate runner's >=24GiB **Linux filesystem** capacity guard. **They are the same `/dev/sdd` filesystem, not 2×929G.** Docker daemon was responsive enough for `docker info` in the screenshot. No build/scan/pull/Cloud action has occurred in this step.

**Host capacity caveat:** WSL2's apparent ~1007G Linux virtual block device quota does **NOT** establish equivalent physical Windows host drive free space; VHDX may be sparse/dynamic. Before four candidate builds, check with **read-only** `df -h /mnt/c` (or `powershell.exe -NoProfile -Command '(Get-PSDrive C).Free/1GB'`) and confirm adequate Windows C: capacity **if the WSL virtual disk resides on C:**. On a relocated VHDX, check its actual backing Windows volume rather than assuming C. Suggest >=24GiB available on host backing volume as conservative preflight, plus prefer additional headroom. If insufficient, STOP; do not prune or delete unrelated data. This host-space check is extra operator prudence and **not** proof of the runner's own host safeguard. The command's Linux `statfs` gate may still pass with a host drive that is too small.

Owner has **not** yet explicitly granted the distinct Stage A four-image local build+OFF smoke approval. The canonical future A command and exact public-read scopes are in `docs/OLDX_STEP05_CONSOLIDATED_FOUR_ROLE_SOURCE_RECEIPT_2026-11-29.md` and [Issue #17 comment](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7258433787). Under fresh separate approval, stage A would only build four new local changed-role candidates with pinned public base+locked npm downloads as needed, OFF smoke and owned cleanup; **no registry push, Grype/SBOM, Cloud/IAM/Firebase/billing config changes, or production**. Preserve old one-shot markers, 4 H2AU image proofs, historical Mediator 57-finding scan and dirty user files. Do not rerun H2AW or old tests.

Status Step05 ACTIVE; security/hosted/G2/G4/G8 HOLD; production OFF/NO-GO. Do not claim Step05 or candidate build has passed.
