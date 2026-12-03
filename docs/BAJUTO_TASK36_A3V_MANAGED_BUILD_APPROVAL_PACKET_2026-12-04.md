# Task 36 A3V managed Gateway approval packet

**Source and offline checks complete. A3V Stage 1 remains HOLD before submission.** Owner admission PASS and the live non-root reporting PASS are preserved. This batch did not repeat them, create a new build marker, submit a job, change Cloud or IAM, or activate Product or Production. [Previous Task 36 record](BAJUTO_TASK36_REPORTING_AND_A3V_TRUSTED_BUILDER_2026-12-04.md) · [Verified reporting smoke](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7389548950)

## Exact reviewed inputs

| Item | Fixed value |
| --- | --- |
| Build request | `deployment/four-role/a3v-managed-gateway-build.request.json` |
| Request SHA256 | `9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929` |
| Direct GitSource commit | `b1168587a1e939f60b17de9ba5624e369b539676` |
| REST method and target | `POST /v1/projects/oldx-staging/locations/asia-south1/builds` at `cloudbuild.googleapis.com` |
| Builder account | `oldx-step04-build@oldx-staging.iam.gserviceaccount.com` |
| Pinned Node context worker child | `docker.io/library/node@sha256:0e2646ab57e77b7a384a0cb59b6815b182c77e1f9c3ba36bd8435bd9c4e6680e`, Node 24.22.3 |
| Pinned Docker worker child | `gcr.io/cloud-builders/docker@sha256:3aec31447a9396fe31802f3fcc2f12ce5898070fc501bb6a2b91932d6686b8b0` |
| Pinned distroless amd64 child | `sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec` |
| Base config SHA256 | `547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563` |
| Gateway context inventory and generated in-image provenance SHA256 | `3c9b715cceaa8d7b6c8f1ba08c4434ab47cca2569762541524c6914223e56cfd` and `c55353c80461c7401b556a75c8baf38d87e010ba81be0a78de9ffc05ab8fbde9` |
| Changed server SHA256 | `7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d` |
| Sole output | `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah:a3v-b116858-managed-once` |
| Offline verifier | `scripts/step05-a3v-managed-provenance.py`, SHA256 `8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c` |
| GoogleHostedWorker v1 PAE key SHA256 | `f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877` |
| Existing non-root reporter SHA256 | `c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b` |

The Dockerfile, allowlist, empty-dependency lockfile and 84-module closure pins from [the prior trust plan](BAJUTO_TASK36_REPORTING_AND_A3V_TRUSTED_BUILDER_2026-12-04.md#fixed-source-and-context) are incorporated in the 95-file context inventory. The recipe checks the packager and graph auditor hashes before running them on the reviewed GitSource, generates the real Gateway provenance file in the isolated shared volume, and enforces the exact bytes before building. The public worker and base manifest/config metadata were digest-checked without downloading image layers. Worker execution compatibility and live provenance serialization remain untested.

## One trusted managed build

The proposed scope is one direct regional Cloud Build on the existing default pool, E2_STANDARD_2, 100 GB worker disk, 20-minute job timeout, 10-minute queue TTL and Cloud Logging only. It follows A8's dedicated builder, direct pinned GitSource and Cloud Build `images` and `VERIFIED` publication pattern. An isolated worker-local smoke runs before automatic publication. It verifies the image config, runtime UID 65532 and explicit OFF, polls TCP readiness locally, then performs one GET `/health` expecting the exact OFF JSON and one Product POST expecting 503. No previous build, image tag, old receipt, trigger or signing operation is reused. The worker has no health route to a deployed service. [A8 historical scope](OLDX_STEP04_G2_A8_SINGLE_TRUSTED_CLOUD_BUILD_APPROVAL_2026-11-22.md) · [Cloud Build config schema](https://docs.cloud.google.com/build/docs/build-config-file-schema)

After new approval, use a non-root owner-controlled submitter with existing authentication. Before claiming a new local submission marker, confirm only the exact recipe/verifier/key hashes, existing API usability and current scoped access, exact GitSource reachability, and the absence of the sole candidate tag using the exact repository/package/tag metadata. Missing, occupied or ambiguous evidence stops. No owner admission replay or permission escalation. The operation requires the following existing access. [Cloud Build permission reference](https://docs.cloud.google.com/build/docs/iam-roles-permissions) · [Artifact Registry permission reference](https://docs.cloud.google.com/iam/docs/roles-permissions/artifactregistry)

| Principal | Scope and access |
| --- | --- |
| Non-root submitter | Staging `cloudbuild.builds.create` and `cloudbuild.builds.get`, `iam.serviceAccounts.actAs` on the exact builder, and applicable `serviceusage.services.use` |
| Named build account | Existing private repository upload/download and candidate tag create/get, plus staging `logging.logEntries.create` |
| Google-managed Cloud Build service agent | Existing provider permissions to fetch the direct GitSource and generate and store signed provenance |
| Independent verifier | Exact repository registry download and `artifactregistry.dockerimages.get`, Artifact Analysis `containeranalysis.occurrences.get/list`, and exact job GET if corroborating job metadata |

A8 is evidence that this pattern worked with that historical configuration. It does not prove live permissions. Use the listed roles only to review existing effective access. If access or API usability cannot be established within the approved scope, stop and preserve the pending decision. Compute list-price estimate is USD 0.12 for 20 charged minutes before any free allowance. Logs, registry storage and transfer, provider scanning and taxes can add cost. The estimate does not cap the bill. [Mumbai Cloud Build pricing](https://cloud.google.com/build/pricing-update#Mumbai-asia-south1)

After preflight, record the fixed target, request checksum and intent in an exclusive owner-local marker using a reviewed one-shot submitter. Send the exact JSON once to the regional REST endpoint, without substitutions or retry. Capture the response and exact build ID privately. An ambiguous response stops for owner-reviewed reconciliation of that intent. Use only exact-job status reads, at most 60 at 30-second intervals within the 30-minute queue-plus-build budget. Stop unresolved work at the deadline. A SUCCESS must have the expected configured service account, exact source, both worker steps, output tag and one reported immutable output. A failed job may have published before provenance completion. Preserve it and record HOLD without a rebuild, tag change or deletion.

## Independent acceptance of one direct child

A8's SLSA verifier v2.7.1 checks v1 source through `buildConfigSource`, while Google's inline manual build schema records `buildConfig` and `resolvedDependencies`. This policy reuses A8's GoogleHostedWorker trust model and the exact v1 public key embedded upstream, and uses OpenSSL for DSSE PAE verification. It checks the signed inline config, exact Git material and invocation, and requires one signed direct child. It rejects index-only provenance, unexpected provider serialization, unsigned source summaries and any signature, material or digest mismatch. The prior A8 attestation cannot authorize or attest this image. [Public key and PAE implementation](https://github.com/slsa-framework/slsa-verifier/blob/v2.7.1/verifiers/internal/gcb/keys/keys.go) · [Inline Cloud Build provenance schema](https://docs.cloud.google.com/build/gcb-buildtypes/google-worker/v1) · [Verifier source URI handling](https://github.com/slsa-framework/slsa-verifier/blob/v2.7.1/verifiers/internal/gcb/slsaprovenance/v1.0/provenance.go)

On an independent non-root verifier host, use only existing read access. Read back the unique expected tag once and bind the direct manifest digest to the exact successful job output. Take the raw child manifest and config bytes and exact base config bytes; never trust a reserialized JSON file for digest checks. Retrieve the digest-specific Artifact Analysis provenance. Pull the child by its immutable digest once; establish the locally extracted server and context files came from a container created from that exact config ID, without starting it. Preserve that custody evidence. Save each input as an owner-only mode-0600 file. The verifier performs the following offline check after those authorized reads. Arguments are placeholders for the owner-private files.

```bash
python3 -I -B scripts/step05-a3v-managed-provenance.py \
  --child-sha256 "$approved_child_hash_without_prefix" --build-id "$recorded_job_id" \
  --provenance "$private_provenance" --child-manifest "$private_manifest" \
  --child-config "$private_config" --base-config "$private_base_config" \
  --packaged-server "$private_extracted_server" --packaged-context "$private_extracted_context"
```

The checker validates ECDSA PAE against the pinned key without trusting a boolean from build logs. It binds the child config to raw manifest bytes, checks the base rootfs prefix, Linux/amd64, local runtime config, exact server bytes and context inventory. The extracted files' custody and verified job-source and service-account readback are separate acceptance evidence. A PASS from the checker alone cannot confirm that those operator-side reads occurred. Use the same child for one owner-private Syft SBOM and Grype scan. Capture versions, DB date, findings, evidence hashes and an explicit exact-digest disposition. Until all are accepted, Stage 1 remains HOLD with no release receipt.

## Reporting and exact additional approval

After the one managed attempt and evidence review, the existing reporting process sends exactly one sanitized `A3V_STAGE1` event. Use a UUIDv4 assigned once and retained with the private attempt receipt. Use `OWNER_REPORTED` for owner evidence forwarded to Codex, or `ACTUAL_LOCAL` for a result observed directly by the non-root reporter operator. Send PASS only when build, smoke, publication, security disposition and independent provenance are verified. Otherwise use HOLD, or FAIL with the actual nonzero exit for a definitive failed outcome. The report contains no digest, source attestation, credentials or task output.

Send via `python3 -I -B scripts/bajuto-task36-report.py publish` with the existing Task 36 schema and the five fields above, supplying only the validated record on stdin. Uncertain delivery uses `reconcile` and the same event ID. Reporting failure never changes the build state, approval or attempt count. A new GitHub smoke is unnecessary.

> I approve one managed Cloud Build Gateway-only candidate in oldx-staging/asia-south1 with request SHA256 9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929 and the named existing builder, for the exact reviewed GitSource and unique output tag above. I approve the bounded prerequisite and exact-job reads, one worker-local OFF smoke, automatic private publication, one exact-child private SBOM and Grype assessment, and independent digest-specific verification using the pinned policy and public key. I accept the USD 0.12 compute estimate plus possible ancillary charges. I authorize no retry, source upload fallback, new permission, API enablement, Cloud Run change, Workflow execution, Product or Production activation.

Owner consent for this managed recipe is **not yet granted**. Existing access and the exact live v1 statement for the inline recipe must still be established. The original owner admission and reporting results stay PASS.

## Offline verification

Seven new focused tests passed, including a real OpenSSL signature and tamper check using a synthetic key, shell syntax checks for both steps, and strict source, recipe, builder, child and context rejection checks. Python compilation and Git whitespace checks passed. A new offline context materialization from an archive of the exact reviewed commit reproduced the 95-file inventory and generated provenance hash. No build, older test, scan, Cloud mutation or new reporting smoke ran.

## Owner decision — 4 December 2026 IST

Owner explicitly replied: “હા, ઉપર દર્શાવેલા ચોક્કસ A3V managed Cloud Build approval packet મુજબ મંજૂરી છે. આગળ વધો.” This approves exactly the managed scope quoted above, including bounded prerequisite reads, one regional Gateway-only build request SHA256 `9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929`, existing named builder, exact source and unique output, private publication, exact-child SBOM/Grype and independent verification, and stated compute estimate plus ancillary charges. No new permission, API enablement, source upload fallback, retry, Cloud Run or Workflow change, Product or Production activation. This supersedes the earlier pending consent sentence only. Existing effective access and reviewed one-shot submitter/custody implementation remain prerequisites. No build marker or submission is claimed by this documentation update. Preserve previous admission and reporting PASS and all consumed markers. Stage 1 OWNER_APPROVED_PENDING_PREREQUISITES_AND_EXECUTION; Stages 2/3 separately gated.
