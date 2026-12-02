# Bajuto Step05 A2P — Owner-approved exact four-A2J Attachments metadata discovery

**Date:** 2 December 2026, ~23:14 IST | Repo `yasminparmar087-ops/oldx-website` | Branch `security-hardening-review` | **Owner-host execution PENDING** | Production OFF.

## Scope and prior evidence (NO REPEAT)

- Owner explicitly replied **"ha manjuri chhe"** to a **NEW bounded, read-only Google Artifact Registry Attachments investigation** for the four immutable CURRENT A2J published images after Mediator OCI referrers responded `"manifests": null` in consumed A2O. This scope is **separate** from previous A2N/A2O runs, and authorizes metadata GET only.
- Previous **A2J four build/push/digests PASS** and **A2L four Syft/Grype reports PASS execution** (57 matches/18 HIGH/0 Critical per image, 12 distinct CVE IDs) are frozen. A2N first-Mediator OCI GET **CONSUMED PARTIAL STOP**; A2O single-Mediator response-shape GET **CONSUMED SUCCESS**. DO NOT rerun any, reset markers, re-fetch the same OCI `/referrers` path, retry Docker builds/pushes or scanners.
- Official documentation: [Artifact Registry attachments.list](https://docs.cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.attachments/list) supports one `GET /v1/projects/*/locations/*/repositories/*/attachments` with `filter=target`, `pageSize`, `pageToken`, and requires `artifactregistry.attachments.list`. [Attachment target resource](https://docs.cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.attachments) accepts image package-version resource names. [Manage attachments](https://docs.cloud.google.com/artifact-registry/docs/manage-metadata-with-attachments) confirms read-only list and target digest-based image references. **This is a different provider REST API than OCI referrers.**

## FROZEN target identities (NOT hosted service URIs)

Each exact target is `projects/oldx-staging/locations/asia-south1/repositories/oldx-staging-images/packages/<image>/versions/sha256:<digest>`.

| Role | Package | Exact linux/amd64 OCI child |
| --- | --- | --- |
| Mediator | `oldx-c2-mediator-h2ah` | `11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0` |
| Gateway | `oldx-c2-gateway-h2ah` | `ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478` |
| Backend | `oldx-c2-backend-h2ah` | `86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea` |
| Reader | `oldx-c2-kms-reader` | `d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e` |

Immutable source-build revision `ce36252695a94b06322d087255a8709d953f59b5`; old H2AJ four images are different source and NOT substitutes.

## Exact bounded A2P source/test implementation

- `scripts/step05-a2p-four-attachments-readonly.py` **blob `aaa3f5d99350b827353c068af1e75c79691e2f38`**, commit `99d9a1d911e3d23536bf7c2b91ffcf4728ea435e`.
- `scripts/step05-a2p-four-attachments-readonly.test.py` **blob `31770a954334c7e02ec27e3a44a079815226e1a2`**, commit `902ca970cb0bc81ff77c4f870b9154e01ead7734`.
- Both source and test Git blobs independently **MATCH** local code tested by Python AST/compile and **13 newly focused offline unittest cases PASS**. These tests mock all registry/SDK responses and do not exercise real cloud IAM/auth/network. Real owner WSL tests/execution have NOT yet been observed.
- Fail-closed `--owner-approve-a2p-four-digest-attachments-readonly-once` required; exact previously existing root WSL, native `gcloud` SDK and private existing isolated account `yasminparmar087@gmail.com`. No token or raw response exposed.
- Owner command must first verify exact pinned commit/blobs, run only these 13 new focused tests/syntax checks, check both consumed A2N/A2O root-private markers, and atomically write fsync'd separate `/root/.oldx-step05-a2p-four-attachments-readonly-once-20261202` **before** any authorization token or GET. Existing markers NEVER touched.
- **One finite run:** only fixed `artifactregistry.googleapis.com` host and exact 4 immutable `target` filter GET sequences; at most **3 pages of 50 results per role = max 12 GETs**; per-request 30-second bound; no retries, redirects, alternative APIs, body dumps, downloads, POST/PUT/PATCH/DELETE. Abort on auth 401/403, malformed data, unexpected target, page token repeat, quota bound/timeouts with consumed A2P marker preserved.
- Report role-level number of attachments and **type hints only** (in-toto/SLSA/attestation or sigstore/cosign/signature vs other), never raw names, annotations, tokens, provenance payload or attachment files. If `attachments` field is **missing**, Google protobuf list omission is reported as zero in the filtered listing; if explicit JSON `null`, report `NULL_UNKNOWN` (not zero) and continue approved roles. A zero count is **limited to this list API/filter** and does not exclude OCI referrers, legacy tags or off-registry attestation. Even nonzero signature *type hint* is not cryptographic signature verification.
- SDK token acquisition may refresh existing owner local auth cache; no Cloud resource mutation. Forbidden to create/modify Cloud Run, IAM, Billing, network, KMS, Firebase, secrets, any registry artifacts, new signatures, production, or redo A2J/A2L tests.

**STATUS BEFORE OWNER WSL COMMAND:** `A2P_OWNER_APPROVED_EXECUTION_PENDING`; `A2P_REAL_ATTACHMENT_RESULTS=UNKNOWN`; `A2P_INDEPENDENT_PROVENANCE=UNVERIFIED`; `STEP05=ACTIVE`; `G2/G4/G8/SECURITY/HOSTED=HOLD`; `PRODUCTION=OFF`. Only owner terminal results justify a later actual execution receipt. No remote operation was performed when preparing this document.
