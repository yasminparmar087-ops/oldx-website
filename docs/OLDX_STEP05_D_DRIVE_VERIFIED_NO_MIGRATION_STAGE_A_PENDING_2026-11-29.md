# BAJUTO Step05 — D: backing volume VERIFIED; four-role local candidates Stage A approval pending

Date: 2026-11-29 ~21:41 IST. Owner WSL root screenshot; previous checkpoint `docs/OLDX_STEP05_D_DRIVE_STORAGE_RELOCATION_OWNER_DIRECTION_2026-11-29.md`. Current GitHub review source commit for the candidate script remains `e1df69f822f98b45666628a6c1a13ed3e33a5e21`. The review branch has advanced with documentation commits; a future shallow clone of branch HEAD will **not** match runner's exact source SHA without an explicit, safe **fresh-clone-only** pin of the known immutable source commit. Never reset owner working checkout or lower source-integrity checks.

## Exact screenshot evidence

```text
D: 93G size 34G used 60G available 36% used /mnt/d
WSL_DISTRO_NAME=OLDX-Ubuntu-24.04
Windows HKCU Lxss mapping: OLDX-Ubuntu-24.04 : D:
C: 131G size 106G used 25G available 81% used /mnt/c
Linux /root on /dev/sdd: 1007G 28G used 929G free (virtual quota)
DockerRoot /var/lib/docker on same /dev/sdd: 929G free
```

Results are grounded in owner read-only WSL commands, not independent access to Windows device. **The named active WSL distro is already on D:**, so **DO NOT migrate/export/import/re-register/unregister or alter Docker data-root**. Both `/root` and `/var/lib/docker` use the same native Linux filesystem within this D:-backed distro; Linux 929G virtual free is NOT physical storage. The actual D: backing volume reports **60G free**, comfortably larger than the *conservative estimated* 24GiB staging floor for one four-role candidate local build/smoke. This is still a prediction, not measured peak usage. Preserve headroom and fail closed on disk pressure; do not prune/delete unrelated files.

## Next bounded action after explicit Stage A owner consent

Single consolidated `4 roles local Linux/AMD64 candidate build + OFF smoke` packet only. Read exact scope in `docs/OLDX_STEP05_CONSOLIDATED_FOUR_ROLE_SOURCE_RECEIPT_2026-11-29.md` and Issue #17 comment #7258433787. Candidate runner `scripts/step05-four-role-candidate-once.mjs` from immutable source `e1df69f822f98b45666628a6c1a13ed3e33a5e21`, runner SHA256 `06383698eaf2942ef37a858e5b1a0adca6a1e5153de47beab726246cda4c7a61`. Its actual exact source+Git integrity and local root+Docker admission rules must remain enforced. With branch HEAD now different, prepare a **new read-only verified bootstrap** that explicitly fetches/checks out the exact frozen source in a newly-created temporary clone, maintains a `security-hardening-review` local branch and clean worktree, and never touches existing owner repo/dirty files. Alternatively Codex can update the source candidate after rerunning affected tests and hash pins; do not pretend `git clone --depth 1` of newer review HEAD directly satisfies the historical pin.

Stage A requires **fresh explicit approval**: one local candidate build and one OFF-smoke for Mediator/Gateway/Backend/Reader; anonymous public base and locked npm dependency reads only where necessary; no private registry push, no Grype/SBOM/cloud/IAM/Firebase billing or production activation. Candidate runner one fresh marker and no automatic retry. 4 images mean up to ~80 minutes bounded build allowance (not an ETA). No Docker cleanup outside exact owned candidate containers. Run the full four-role batch only if capacity/preflight/credentials/privacy guard passes, else STOP. No previous H2AW/H2AV/H2AU repeats or historical Mediator scan.

**Status:** Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF/NO-GO. This note records read-only D: verification, **not** Stage A execution approval.
