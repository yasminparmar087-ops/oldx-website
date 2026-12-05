# Step05 guarded scaffolding and base-only launchers

Prepared from `f325cb242e15fcc9dfa43a1d27f94148614c243a`. The retained collision receipt is bound to SHA-256 `4c3c2f73ff71359c71d07c3dca44d7c00ac48924f3231d7282aaaeeddd44be58`. The owner screenshot reported all seven APIs enabled and project permissions effective, eleven 404 collision reads, and no cloud writes. The private receipt must still authenticate on the owner host. A 404 means absent or hidden. Preserve the original draft, collision receipt, and four completed health and cleanup gates. [Owner collision evidence](BAJUTO_TASK37_V2_ACTUAL_COLLISION_NEXT_APPROVAL_2026-12-05.md)

## Decision A — empty staging scaffolding

The later evidence-bound workflow supersedes the approval schema below. [Current scaffold authority and approval workflow](BAJUTO_TASK37_V2_AUTHORITY_AND_NODE_REFRESH_2026-12-05.md)

The [execution-disabled decision packet](../deployment/four-role/v2-owner-launchers-proposal.json) pins the launcher files and all seven proposed resources.

| Count | Exact targets | Initial settings |
| --- | --- | --- |
| 3 | `oldx-step05-v2-config`, `oldx-step05-v2-trust`, `oldx-step05-v2-cursor` | Global Secret Manager containers with Mumbai-only user-managed replication and attempt label. No versions. |
| 2 | `oldx-step05-v2-publisher`, `oldx-step05-v2-client` | Workload service accounts in `oldx-staging`, no user-managed keys and no role assignment. Retain immutable numeric IDs and the attempt description bound in each create. |
| 2 | `oldx-staging-step05-v2-38472235077`, `oldx-staging-step05-fixtures-38472235077` | Private Mumbai Standard buckets with PAP enforced, UBLA enabled and attempt label. No object, IAM policy edit or retention lock in this stage. |

The approved owner reviews organization restrictions and inherited IAM, verifies exclusive access and exact project parent, corroborates the seven reserved names from authorized evidence, and approves this create-only scope separately. Prepare root-owned 0600 `/root/.local/state/oldx-step05-v2-scaffold-approval.json` with exactly these fields.

| Field | Value |
| --- | --- |
| `schema`, `checkpoint` | `bajuto.step05.v2.scaffold.approval.v1`, `f325cb242e15fcc9dfa43a1d27f94148614c243a` |
| `owner`, `collisionSha256` | Existing pinned staging owner account, exact retained collision hash above |
| `attempt`, `approvedAt`, `expiresAt` | 32 lowercase hex attempt ID, UTC timestamps covering at most 20 minutes |
| `verifiedSlots` | `["secret_config","secret_trust","secret_cursor","account_publisher","account_client","activationBucket","fixtureBucket"]` |
| `exactParent`, `constraintsReviewed`, `existingAccessReviewed`, `createOnlyApproved` | `projects/oldx-staging` and three explicit true review/approval values |

```sh
python3 scripts/step05-v2-scaffold-once.py --owner-approved-step05-v2-create-empty-scaffolding --approval-sha256=<exact-private-approval-SHA256>
```

The launcher reads and validates both retained private files. It checks only the three existing create permissions at the exact project parent immediately before claiming the journal. Existing access is a prerequisite. The fresh call does not grant access, repeat the collision queries, or prove future-resource permissions. Each write is a provider create-only POST with an exact requested name, attempt marker and durable intent. The launcher records HTTP outcome and validated ownership, then stops at the first refusal, collision, timeout, incomplete response, expiry or unknown. It never updates an occupied name or replays even a partially completed attempt. [Secret create](https://docs.cloud.google.com/secret-manager/docs/creating-and-accessing-secrets) · [Service account create](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/create) · [Bucket insert and unique namespace](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/insert)

### Cleanup boundary

No cleanup or rollback write is authorized by this launcher. An intent or HTTP success without validated ownership requires separate exact metadata reconciliation. For empty secret cleanup require the same parent/name, attempt label, create time and unchanged etag, then prove zero versions and preserve IAM evidence. For workload accounts require the returned immutable numeric ID, exact scope and attempt description, verify no user keys, attachments, grants or concurrent use, and target that unique ID under a separate exclusive window. The IAM account etag is deprecated. For buckets require attempt label, project, create time, PAP/UBLA and unchanged metageneration, verify no objects or IAM drift, and approve only conditional deletion of the exact bucket. Any ambiguity, change or new data keeps cleanup on HOLD. Preserve the journal in every outcome. [Secret etag controls](https://docs.cloud.google.com/secret-manager/docs/etags) · [Service account identity fields](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts) · [Bucket metadata](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets)

## Separate decision — independent signing custody

- **Three independently administered hardware custodians.** Assign declaration, observed readback and lifecycle authorization to three operators with separate administration, recovery and audit. Each device must support non-exportable RSA 3072 and the exact PKCS#1 v1.5 SHA-256 interface. Review signing over the canonical V2 bytes, public SPKI SHA-256, physical recovery, operators and key administrators. Compare vendor and audit costs against the approved budget.
- **Three separate Cloud HSM authority boundaries.** Use independently administered projects or equivalent existing reviewed boundaries with no inherited principal that can edit policies, grant signing, impersonate the holders, or take over all three. Each signer uses exact key-version authority, separately from approvers, publishers, runtime principals and the request KMS signer. Check organization policy, service agents, break-glass paths and audit retention. At Google's published first-tier rate, three active RSA-3072 HSM key versions are about USD 7.50 per month before operations, tax or other charges. Confirm billing and effective administration before choosing. [Google Cloud HSM pricing](https://cloud.google.com/security/products/security-key-management)

The reserved ring lookup supplied metadata only. Actual custody, public pins and costs remain a distinct owner decision. Neither launcher creates keys or signs anything.

## Decision B — custom-base-only managed build

**Current submission HOLD.** Node 24.23.0 predates the officially announced December 9 Node 24 High-severity security release. The current lock fails before a Google token or marker. After publication, authenticate the fixed official source and updated checksum signature, update the Node source and reproducibility epoch pins, rerun only the affected authenticated closure verification, and refresh packet/launcher/verifier pins. Keep the rest of the verified 124-package closure if the Debian index and packages remain current. The existing signed index expires December 12 at 04:02:54 UTC. The launcher requires a version newer than 24.23.0, the matching published advisory bytes, and the latest official Node 24 release dated December 9 or later. No upstream Distroless wait or old base build is needed. [Node security release announcement](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases) · [Current locked pre-advisory release](https://nodejs.org/en/blog/release/v24.23.0)

After those checks, render the exact request hash without credentials using `python3 scripts/step05-v2-base-build-once.py --render-request --source=<reviewed-branch-tip-SHA> --attempt=<16-lowercase-hex>`. Create root-owned 0600 `/root/.local/state/oldx-step05-v2-base-only-approval.json`.

| Field | Value |
| --- | --- |
| `schema`, `checkpoint`, `owner` | `bajuto.step05.v2.base.approval.v1`, `f325cb242e15fcc9dfa43a1d27f94148614c243a`, existing pinned staging owner |
| `packetSha256`, `recipeSha256`, `officialAdvisorySha256` | Current approved base packet, rendered canonical request and exact official fixed-release advisory response hashes |
| `sourceRevision`, `attempt`, `approvedAt`, `expiresAt` | Exact reviewed branch tip, 16-hex attempt, UTC approval window no greater than 20 minutes |
| `acknowledgedCost`, `signedSourceClosureVerified` | True only after the named owner reviews build cost and authenticates the closure including the refreshed release |

```sh
python3 scripts/step05-v2-base-build-once.py --owner-approved-step05-v2-base-build-once --approval-sha256=<exact-private-approval-SHA256>
```

Before the one allowed submit, the launcher verifies exact branch tip and reachability, existing APIs, direct owner permissions including `actAs`, the exact builder and service-agent permissions, and a fresh tag check. The existing staging repository must enforce immutable tags. An unavailable setting is HOLD and gives no permission to modify the repository. The request binds an exact direct Git revision, one regional VERIFIED base build and single tagged image. The first worker downloads only the exact Debian/Node public materials, verifies hash and size, and writes the deterministic context inventory. The pinned Docker worker compiles offline, runs the nonroot linkage, CA and zstd smoke, and labels the output config with the source and material receipt hash. Submission records the exact request bytes and validated operation/build IDs. Acceptance remains pending and cannot count as a successful build or eligible digest. A conflict or uncertain submit leaves the marker for separate readback. No poll, cancel or automatic retry is included. [Base build packet](../deployment/four-role/v2-custom-base-build-proposal.json) · [Build provenance](https://docs.cloud.google.com/build/docs/securing-builds/generate-validate-build-provenance)

### Independent verification before the four-role gate

Use a separately approved verifier and new-digest security check. Copy only the exact build intent, acceptance, request, successful Build metadata, Google DSSE provenance, raw Linux/amd64 manifest/config, materials receipt and pinned Syft/Grype outputs into a private verifier folder. The artifact digest, OCI config labels, exact signed Git source and recipe, and build ID must agree. Retain a separately signed receipt binding the independently retrieved child digest, config, exact materials and scan hashes, Grype's SBOM input, runtime linkage and approved positive/negative TLS and SBOM reconciliation. Invoke [the offline verifier](../scripts/step05-v2-verify-built-base.py) as the independent nonroot verifier with the approved public verifier PEM hash and build acknowledgment hash. It verifies the inherited Google trust pin, byte-exact build and independently signed evidence, rejects Grype databases older than 48 hours, and keeps unresolved Critical, High and unknown findings on HOLD. It performs no scan or signing. Use a fresh post-publication image and per-digest receipt. All four roles remain HOLD until this evidence and actual resource/custody evidence pass review.

Five focused tests passed through the launcher entrypoints and actual HTTP transport framing with mocked connections, covering seven exact create requests, stop on conflict, replay prevention, current Node pre-auth HOLD, one hypothetical future submit, and offline scan freshness and severity. Worker JavaScript syntax checks passed. No cloud mutations, resource creation, build submission, signing, keys, deployments, grants or scans were performed. Product and Production OFF.
