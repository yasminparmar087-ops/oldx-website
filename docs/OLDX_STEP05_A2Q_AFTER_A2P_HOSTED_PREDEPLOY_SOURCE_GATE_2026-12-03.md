# Bajuto / OLDX — Step05 A2Q: post-A2P source-only predeploy gate
**Date:** 3 December 2026 (IST) | **Branch:** `security-hardening-review` | **Execution:** SOURCE-ONLY / NO CLOUD MUTATIONS | **Production:** OFF

## Purpose and frozen checkpoint
This is the *next distinct* source review after owner-executed A2P succeeded. It is **not** an additional registry scan, OCI referrer query, cloud permission probe, runtime test, build, signing or Cloud Run deployment. Preserve all consumed one-shot markers and evidence; don't silently restart successful or partial operations.

* A2J: exactly four **current-source** Linux/amd64 children published and independently checked for remote child/config bindings by the previously approved publisher; source revision `ce36252695a94b06322d087255a8709d953f59b5`. The immutable identities live in `deployment/four-role/a2j-four-immutable-images-pinned-proposal.json`; **do not replace them with historical H2AJ digests**.
* A2J local UID65532 DEFAULT-OFF health 200 and Product 503 verified, but **not hosted acceptance**.
* A2K/A2L: selective scan FINISHED (saved Mediator SBOM reused): Syft packages by role 86/16/202/16; Grype 57 matches, 18 HIGH, 0 Critical per role, 12 distinct HIGH CVE IDs sharing the same package-version signatures. No blanket HIGH waiver; no rescan until material fix/change.
* A2N: Mediator OCI referrers parse STOP (marker consumed). A2O: Mediator referrers `manifests:null` (consumed); NULL is **not** an empty array. A2P: four **filtered Artifact Registry Attachments List** API GETs, one per frozen image, returned 0 attachments each, 4 GETs total, owner 13/13 focused tests PASS, `A2P_COMMAND_EXIT_SUCCESS` and one-shot marker CONSUMED. The result is limited to that API/targets/time and does not disprove alternate signature channels.
* **Independently witnessed current-build digest-bound provenance: UNVERIFIED**. Owner-local Docker build + explicit Docker push is not Cloud Build verified provenance; upstream Distroless signing, local `sourceProvenanceSha256`, and request-signing KMS key cannot fill this gap retroactively.
* Dedicated VPC/subnet/PGA created and verified; direct Cloud Run Service Agent `roles/run.serviceAgent` project binding observed present/unconditional. **Do not repeat** network creation or that direct-role read.
* `deployment/four-role/manifest.json` remains `executionAllowed:false`, `OLDX_H2AH_ENABLED=false`, internal ingress, all-traffic Direct VPC egress. Its unknown image/URI/revision/secret placeholders are **not** a deployable template. The frozen A2J proposal's historic `securityScan` fields predate A2L and must not override the later A2L receipt; keep immutable evidence separate.

## Newly reconciled exact rollout dependencies (source-only facts, not remote PASS)

### 1. Deployer / IAM
The four *already named*, distinct runtime service accounts in the source manifest are:
| Role | Cloud Run proposed service | Runtime service identity |
| --- | --- | --- |
| Mediator | `oldx-c2-mediator-h2ah` | `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com` |
| Gateway | `oldx-c2-gateway-h2ah` | `oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com` |
| Backend | `oldx-c2-backend-h2ah` | `oldx-c2-product-backend@oldx-staging.iam.gserviceaccount.com` |
| Reader | `oldx-c2-kms-reader-h2ah` | `oldx-c2-kms-reader@oldx-staging.iam.gserviceaccount.com` |

**Unknown:** exact deployer principal, its effective scoped Cloud Run deploy permission, its `iam.serviceAccounts.actAs` on each of those four identities, and any applicable higher-level deny/permission-boundary constraints. Direct `roles/run.serviceAgent` member evidence is NOT a deployer actAs proof; no blanket role grant to app runtime SAs. The current four hosted targets are not proven created, so do not invent effective Cloud Run Invoker bindings on them.

Manifest's six directed **source-only planned** invoker edges (not actual IAM grants): Mediator→Gateway (product), Gateway→Backend (product+claimSign), Gateway→Reader (sign-version/sign-public), Backend→Reader (verify-version/verify-public), Mediator→Backend (reserve/finish/guest control ONLY), Reader→Backend (consumeStatusRead ONLY). Later per-destination exact `roles/run.invoker` bindings must be assessed and separately approved; no `allUsers`, project-wide Invoker, or claims of exclusive access from a direct-policy snapshot.

**Smallest distinct next verification, after an exact owner-approved READ-ONLY scope:** identify the deploying principal once; check effective `run.services.create/update` (as applicable) and `iam.serviceAccounts.actAs` only for the four named service accounts; report PASS/DENIED/UNKNOWN per target and inspect deny/condition limitations if present. No policy change, SA recreation, old H2Z sweep or previous service-agent direct-role requery. If the environment cannot perform effective permission checks, record UNKNOWN, not a false PASS.

### 2. Runtime secrets / controller custody
The manifest contains **9 source-planned mounts**: per-role four `runtime.json` mounts (path `/run/oldx/config`), four independently governed `controller-spki.sha256` mounts (path `/run/oldx/trust`), and Backend-only 32-byte `cursor-key` at `/run/oldx/cursor`. Corresponding Secret Manager names and **numeric version IDs** remain `UNKNOWN_*`. `runtime-config.example.json` includes placeholder controller public key, URI/revision, release/policy digests, payload/signatures, and authorizations; it is NONEXECUTABLE. Existing KMS version `projects/oldx-staging/locations/asia-south1/keyRings/oldx-c2-h2-signing/cryptoKeys/oldx-c2-attestation-rs256/cryptoKeyVersions/1` is request-signing, **not** independent controller custody or container build provenance.

**Next source decision:** owner-held exact secret IDs, numeric versions, expected file paths, legitimate writer/trust root and four runtime readers; resolve provenance and availability through separately scoped metadata-only verification (no raw values, no `latest`, no secretAccess grant or creation/import/rotation without approval).

### 3. Network reachability
Frozen topology: `oldx-c2-staging-private-vpc` / `oldx-c2-staging-asia-south1` (`10.80.72.0/24`), Private Google Access TRUE, Cloud Run ingress `internal`, Direct VPC egress `all-traffic`, no automatically provisioned NAT/LB/PSC. The six planned HTTP edges need correct `run.app` DNS/internal classification, source-identity Invoker and route/egress. Private Google Access/one service-agent direct role alone do **not** establish end-to-end private path. `all-traffic` with no NAT may block public endpoints. An independent, owner-approved **hosted OFF** connectivity proof is still required after IAM/config readiness; never switch to public ingress just to make a health probe pass.

### 4. Provenance decision (hard release gate)
Official Cloud Build documentation states it cannot produce verified build provenance for images **explicitly pushed with `docker push`**. A future *new controlled Cloud Build* with output `images` and `options.requestedVerifyOption: VERIFIED` is a possible provenance-producing route **only for new build digests**, subject to separate owner approval, cost/role/build-environment review and new source-to-subject/issuer verification. It can require focused new-image security scanning and risk disposition; it is **not** a replay of A2J. No build or Cloud Build enablement is authorized by this document. Merely signing the four previously built digests today does not attest a trusted historical builder.

## Fast sequence: only work that is actually new
1. **Done in this document:** reconcile four SAs, six caller→callee edges, nine numeric-version secret mounts, already verified VPC/service-agent facts, and unverified builder origin. Existing A2M matrix remains the baseline; A2Q adds concrete per-target predeploy mapping and A2P outcome.
2. **Next, separately scoped and owner-approved READ-ONLY:** one consolidated deployer `actAs`/Cloud Run effective-permission assessment **for the exact four SAs and one deployer only**, rather than another broad IAM scan. No authorizations are implied by this source review.
3. **In parallel source-only:** resolve proposed secret IDs/numeric versions/controller custody in a separate owner-held non-secret metadata worksheet; map six private HTTP edges to expected endpoints and DNS/egress dependencies. Do not copy secrets to repository or output.
4. **Separate owner decision:** trusted new provenance-producing build versus explicit documented residual-risk treatment; any genuine new build requires fresh digest security evidence. DO NOT infer that current provenance has been verified.
5. **Only after gates pass:** independently approved exact private DEFAULT-OFF hosted deployment, source/OCI/runtime identity/health proof; independently approved bounded enabled synthetic 2-actor staging acceptance; release G2/G4/G8/security/cost GO remains separately decided.

**Immutable boundary:** A2J build & publication, A2K/A2L Syft/Grype, A2N/A2O/A2P metadata, H2Z/service-agent role and dedicated VPC probes are consumed NO REPEAT. No Docker, registry/API GET, Cloud Run deploy, IAM/Secret Manager/Firestore/Firebase write, new signing, billing or production operation in A2Q. Step05 ACTIVE; G2/G4/G8/security/provenance/hosted HOLD; Production OFF.

## Source and official references
- [A2P owner actual result](OLDX_STEP05_A2P_FOUR_A2J_ATTACHMENTS_READONLY_OWNER_APPROVAL_2026-12-02.md)
- [A2M gate baseline](OLDX_STEP05_A2M_PROVENANCE_IAM_PRIVATE_ROUTING_GATE_MATRIX_2026-12-02.md)
- [A2J release candidate identities](../deployment/four-role/a2j-four-immutable-images-pinned-proposal.json)
- [Source-only four-role manifest](../deployment/four-role/manifest.json)
- [Example placeholder runtime configuration](../deployment/four-role/runtime-config.example.json)
- https://docs.cloud.google.com/build/docs/securing-builds/generate-validate-build-provenance
- https://docs.cloud.google.com/run/docs/configuring/services/service-identity
- https://docs.cloud.google.com/run/docs/securing/private-networking
- https://docs.cloud.google.com/run/docs/configuring/networking-best-practices
