# BAJUTO Step05 — Owner-reported exact A2E stopped-container cleanup REMOVED_ABSENCE_CONFIRMED

Date: 2026-11-30 ~23:42 IST. This checkpoint records the latest **actual owner WSL screenshot**; it is not a fresh Docker operation performed by ChatGPT. Review branch `security-hardening-review`.

## Actual screenshot evidence

- Owner executed the previously **explicitly approved Packet 1 only**, as saved in `docs/OLDX_STEP05_A2E_EXACT_STOPPED_CLEANUP_OWNER_PACKET1_APPROVED_2026-11-30.md` (docs approval commit `7a0d8c511eb3d08f2a914c033777efcd18db8bc2`).
- Exact approved source code `cde0e7d44507fbf44bc75ba054c7236e35289c95`, runner `scripts/step05-a2e-exact-stopped-cleanup-once.mjs`. Owner terminal displayed `scripts/step05-a2e-exact-stopped-cleanup-once.mjs: OK` for the pinned LF SHA256 `1a48eb6f5b8404f253890c3143956d724cd7f18d5a65e39ecdb2967ab432d4f7`.
- Runner final JSON screenshot: `scope=oldx.a2e.exact-stopped-cleanup.v1`, `status=REMOVED_ABSENCE_CONFIRMED`, `planSha256=b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9`, `containerId=98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275`, `approvedSource=cde0e7d44507fbf44bc75ba054c7236e35289c95`, `sourceRevision=7a0d8c511eb3d08f2a914c033777efcd18db8bc2`, `production=OFF`, `security=HOLD`. The runner emitted receiptSha256; screenshot indicates receipt was saved; the private evidence bytes were not separately inspected here.
- Source-reviewed `cleanupStoppedTarget()`: only after exact-ID, image, name, source, owner labels, configuration and stopped-safe-state verification does it claim cleanup marker and invoke ONE non-force/no-volume `docker container rm <exact-ID>`, verify exact ID acknowledgement, then an exact-ID inspect absence proof, before returning `REMOVED_ABSENCE_CONFIRMED`.
- Thus the owner-visible result is credible explicit confirmation of removal plus absence proof for this **single A2E stopped probe**, not any other resource. No source/image build, registry push, Cloud mutation, production enable or CVE waiver is claimed.
- Do **not** re-run Packet1 or clear `/root/.oldx-step05-a2e-stopped-cleanup-once-20261130`; preserve old A2C/A2D/A2E markers, Docker bases and private receipts.

## NEXT gate (Packet 2 remains NOT APPROVED)

Now source code may check cleanup evidence and real-time host/cache/source integrity in the **marker-free `A2F` preflight**. In frozen code `scripts/step05-stage-a2f-control.mjs` `preflightA2F()` checks exact old ID absence AND `verifyCleanupEvidence()` private marker/summary/rm acknowledgement/absence receipt, plus code SHA, tool npm/Node bytes, 4 historical proofs, physical Windows D: >=24GiB, native ext4/Docker free, local Docker API/architecture and exact two base IDs/RepoDigests; static Mediator/Gateway/Backend/Reader import/COPY/lock/OFF audit. This passive gate does not consume the new A2F execution marker `/root/.oldx-step05-stage-a2f-once-20261130`.

**To avoid duplicated work**, the separately proposed A2F execution mode automatically performs fresh marker-free preflight before claiming its own marker. There is no need to manually run a duplicate preview if the owner decides to separately approve Packet 2. Any preflight STOP is not a successful Node/build proof.

Packet 2 requires a **separate new explicit owner approval**, which is not present in this screenshot: two actual Node24>=12 probes, two isolated anonymous locked npm materializations, four readonly network-none source-import checks, ONE Mediator local linux/amd64 candidate build plus OFF health200/Product503/nonroot/isolation/SIGTERM/OOM/owned cleanup, then conditional Gateway/Backend/Reader sequentially only on complete prior PASS. No base repull, old scans, registry push, Grype/SBOM, Cloud/Firebase/IAM/KMS/billing/deploy/CI, production, or security-risk waiver. User was told only cleanup had been approved.

Status: Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO. Actual Node versions and all four new candidate image builds/runtime still NOT_RUN as of owner screenshot.
