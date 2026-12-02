# Bajuto Step 05 A2K — four A2J published-image scans (owner decision pending)

## Owner actual tool readiness — 2 Dec 2026 ~21:49 IST

Owner root WSL screenshot: recovered Syft, Grype, and root-protected copied Syft SHA256 each OK; SCANNER_BINARY_HASHES=PASS. Syft v1.57.1 Linux/amd64 at /root/oldx-tools/a2j-scanner-tools/syft SHA256 de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe. Grype v0.122.1 Linux/amd64 at /root/oldx-tools/grype-v0.122.1/grype SHA256 322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b. Cached DB schema v6.1.10 built 2026-11-28T06:20:09Z and Status: valid, GRYPE_DATABASE_CHECK=PASS. Database readiness does NOT prove any image free of CVEs or that the database contains all latest reports. No reinstall needed, no image scanned during readiness check.

## Separate NEW A2K source-only preparation

- One-shot runner: scripts/step05-a2k-four-new-a2j-sbom-grype-once.py; new marker /root/.oldx-step05-a2k-new-four-digest-scans-once-20261202; independent of already-consumed A2J local/build/publication and historical H2AK old-source scan.
- New offline test file scripts/step05-a2k-four-new-a2j-sbom-grype-once.test.py contains seven focused tests. They are PREPARED, not executed in actual owner WSL or on this tool host. Require actual syntax + focused offline results before new scanner invocation.
- Explicit fresh owner flag --owner-approve-four-current-a2j-local-sbom-grype-once is required. Without exact flag, runner exits before Docker or marker write. It first verifies exact published A2J journal and four distinct new linux/amd64 child digests at corrected source ce36252695a94b06322d087255a8709d953f59b5, each local retained ID and random A2J release tag, nonroot and default OFF labels, and SHA-verified existing scanner binaries.
- Invokes only local Docker image inspect for all four existing images, then Syft docker:local-release-tag squashed JSON and Grype sbom:private-file JSON, each role once. Syft receives Docker-only local source, not registry source. Grype DB auto-update OFF. No new image build, pull, push, retag, runtime, Cloud Run, IAM, Firebase, gcloud, public access, billing or production.
- Marker is consumed just before first new SBOM. Mode0600 marker/journal and private mode0700 evidence directory. Role-by-role persistent progress records and raw private JSON hash, packages, Grype severity counts and DB metadata. Stop on first failure, do not automatically repeat scans, preserve partial evidence.
- This is local scanner evidence tied to previously published digests, NOT independent builder SLSA signature/attestation or an absolute security clearance. New findings must be assessed against G2/G4/G8 before any hosted deployment. Default OFF/production OFF.

## NEXT decision and retained boundaries

Request one separate owner consent for four CURRENT A2J local SBOM+Grype scans only, including creating one new local marker and private reports. After approval, provide one NEW exact-Git-SHA-pinned runner that validates Python syntax, runs focused offline tests, and starts only the permitted four scans. No automatic hosted/cloud operations. Historic H2AJ scans, VPC, IAM, builds, and A2J publication remain no-repeat.

STATUS: A2J_FOUR_LOCAL_RUNTIME=PASS; A2J_FOUR_PUBLISHED=PASS; SYFT_GRYPE_BINARY_DB=OWNER_ACTUAL_PASS; A2K_SCANS=NOT_STARTED; PROVENANCE=HOLD; G2/G4/G8/HOSTED=HOLD; PRODUCTION=OFF_NO_GO.

## Owner approval — 2 Dec 2026 (after scanner readiness)

Owner explicitly said `ha manjuri chhe` for **ONE** new bounded local Syft SBOM + Grype vulnerability scan of Mediator, Gateway, Backend and Reader for the already published corrected A2J source; this permits creation of the distinct A2K local one-shot marker, exact local-only Docker image inspections and four Syft/Grype pairs with private evidence. No permission for registry pulls/writes, new builds, image deletion/cleanup, Cloud Run deploy, IAM/Firebase mutations, live enabled flows or production. No new security scan has yet executed as of this source note.

**Final approved new source (fixed private stderr and Docker-only scanner):** `79cd8bcc1c72e388c8a6ba3f6f8e5b5ec1e80ae6`, blob `8ea774bdd02e8b091b645f19ce05ac7b8f27cca0` for `scripts/step05-a2k-four-new-a2j-sbom-grype-once.py`; offline test blob `44a4aa30947cb8dfb20acbe24aa518add20ae4e6` for `scripts/step05-a2k-four-new-a2j-sbom-grype-once.test.py`. Exact GitHub file readback checked at pinned commit. Seven tests authored but actual execution on owner WSL is REQUIRED before scan; do not claim PASS beforehand. The one pasted WSL root command in owner chat first `git hash-object` checks both blobs, AST-parses both Python files, runs 7 focused offline tests fail-closed, then invokes one 45-minute outer-timeout bounded exact A2K scan. On `STOP_A2K_NO_AUTOMATIC_RETRY`, preserve all journal/private reports/scan stderr and do not rerun.

Successful scanner output will be `A2K_RESULT=FOUR_LOCAL_IMAGE_SBOM_GRYPE_COMPLETE_SECURITY_HOLD` plus four role severity summaries. Reports are vulnerable-package evidence, not an independent signature/attestation or production GO. Private data must not be pasted publicly; use sanitized counts only.
