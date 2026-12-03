# Task 36 A3V Managed Stage 1 execution handoff

**HOLD before submission.** The owner approved the exact managed request at `311364c1b11661613024c2bf1e7c30bab90aa22a`. The request still hashes to `9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929`. The prior owner admission and live non-root reporter PASS receipts are preserved. [Approved packet](BAJUTO_TASK36_A3V_MANAGED_BUILD_APPROVAL_PACKET_2026-12-04.md)

The execution workspace ran as UID 1001, had no accessible native Google Cloud SDK in its command path, and could not access the previously documented owner-root SDK and configuration paths. The earlier workspace Docker socket denial also leaves local independent image custody unavailable here. No token or private root receipt was read. No Cloud call, build submission, marker claim, worker smoke, publication, immutable digest readback, signed provenance verification, SBOM or vulnerability scan occurred. A sanitized workspace HOLD was sent through the existing non-root reporter and verified by its readback. [Workspace HOLD report](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7390140051)

## Reviewed launcher

`scripts/step05-a3v-managed-stage1-once.py` SHA256 `8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070`.

- The launcher verifies the request, verifier, provider key, reporter and scanner hashes. It requires an existing non-root owner SDK profile, local Linux/amd64 Docker readback access, and a valid cached Grype DB at most 120 hours old, following the prior scanner guard. It confirms public reachability of the exact Git commit, existing API usability, effective permissions and absence of the sole candidate tag. A failed or ambiguous check stops before submission, without consuming the marker. The owner has to supply tools and effective access already available to the non-root operator. The earlier owner-root admission does not establish such access. [Cloud Build regional request and response](https://docs.cloud.google.com/build/docs/running-builds/submit-build-via-cli-api)
- The private state directory doubles as the one-shot marker. The launcher records and syncs intent before posting the exact JSON once. It preserves the submit acknowledgment and uses at most 60 exact-job GETs with a 30-minute budget. Loss of acknowledgment, pending status at the deadline, interruption or post-submission verification failure leaves the marker consumed. Preserve partial results and reconcile only under reviewed scope. A timed-out poll does not cancel a remote build.
- A successful job must report the named builder, exact GitSource, two successful steps and sole candidate tag. Acceptance then requires exact tag and raw direct-child readback, pinned-key signed provenance, and private image custody verification from a never-started container. One Syft SBOM and one Grype scan use that child after custody and signature checks. The journal retains the report hashes, tool versions, DB date and finding counts. The launcher leaves the release on HOLD pending the exact-digest security disposition even if all evidence is collected.
- Private evidence is under `~/.local/state/oldx-a3v-managed-once-20261204`. Share only sanitized status, the immutable digest and summary hashes. After a consumed attempt, the pinned reporter sends one structured result. If delivery is uncertain, preserve the event ID for the existing reporter reconciliation path. A local marker protects one owner profile, so designate one operator and host for this attempt. Live permissions, provider response compatibility and the availability of a current pinned scanner cache remain unverified.

Twelve new focused synthetic tests passed. They covered exact inputs, prerequisite and tag failure, one submission and ambiguous acknowledgment, exact-job scope and polling deadline, smoke/source rejection, direct-child enforcement, exclusive private receipts, scan metadata and structured reporting. Python compilation and Git whitespace checks passed. No prior tests, admission, builds or scans were repeated. Stages 2 and 3 remain separately gated. Product and Production remain OFF.

## One owner WSL command

From the verified branch checkout, run as the designated non-root owner with the four variables pointing to existing Linux SDK, private SDK config and pinned scanners. Keep the previously reviewed scope. If a prerequisite is missing, leave Stage 1 on HOLD. Do not use sudo, copy root credentials, change permissions, enable APIs or reset a marker.

```bash
printf '%s\n' '8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070  scripts/step05-a3v-managed-stage1-once.py' |
  sha256sum --check --strict &&
python3 -I -B scripts/step05-a3v-managed-stage1-once.py \
  --approval 311364c1b11661613024c2bf1e7c30bab90aa22a \
  --gcloud "${A3V_GCLOUD:?existing native Linux gcloud path}" \
  --sdk-config "${A3V_SDK_CONFIG:?existing non-root owner SDK config}" \
  --syft "${A3V_SYFT:?existing pinned Syft path}" \
  --grype "${A3V_GRYPE:?existing pinned Grype path}"
```
