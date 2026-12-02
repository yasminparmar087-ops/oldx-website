# Bajuto / OLDX Step05 A2N — current four-image provenance source inventory and safe remote-discovery proposal

**2 December 2026. Source-only implementation and tests, not owner-host remote execution.**
Repository: `yasminparmar087-ops/oldx-website`, branch `security-hardening-review`. Step05 ACTIVE; G2/G4/G8/provenance/hosted HOLD; production OFF.

## Exact audit of existing GitHub evidence (NO reruns)
The GitHub branch-tree API returned a **complete, untruncated list of 1,584 entries** at inspected branch HEAD `8edcff56dbe555e1dd6711d4e1fb0b2179b12b50` before A2N files were added. Reviewed relevant A2J publisher, source-provenance placeholder, CI workflows, older attestation receipts, H2U base-signature proof, A2M matrix and A2J immutable proposal.

| Existing evidence | What is actually supported | What is **NOT** supported |
| --- | --- | --- |
| `deployment/four-role/source-provenance.json` | GitHub-tracked file **is a template**: `role:"UNKNOWN_UNBUILT"`, `sourceRevision:null`, `files:{}`, `status:"GENERATE_IN_ISOLATED_SOURCE_BUNDLE_BEFORE_BUILD"` | It is not an independent cryptographic build attestation or evidence the four A2J OCI children were signed |
| `scripts/step05-a2j-publish.py` | Earlier owner runner verified each retained local image ID and pushed a new source-specific tag, then read back the remote OCI **child digest + config** and journaled a `sourceProvenanceSha256` value | The `sourceProvenanceSha256` hash is **not a signature** and the publisher has no demonstrated separate attestation/signing operation. Pushing an image and retaining a hash do not cryptographically prove build producer identity |
| `.github/workflows/oldx-step04-distroless-one-shot.yml` | Historical Step04 source workflow; code explicitly has `if: false` for the consumed attempt | Not a new current A2J four-image provenance workflow |
| `.github/workflows/product-read-container.yml` | Product read container smoke for separate workflow/image | Not an A2J four-role independent signed-build attestation |
| `docs/OLDX_STEP05_H2U_DISTROLESS_NODE24_COSIGN_ACTUAL_PASS_CONFIG_NEXT_2026-11-27.md` | Owner previously Cosign-verified upstream **Distroless Node24** OCI **index** `sha256:675c532423b908f9e56f9d60a4e62309b63cd2a3175acb90a46b96f7ee68e121`, keyless subject `keyless@distroless.iam.gserviceaccount.com` | A trusted **base index** signature is not a signature over the four derived A2J image child manifests |
| `docs/OLDX_STEP04_G2_A8_SLSA_PASS_SIGNED_SOURCE_MATERIALS_2026-11-23.md` | Historical Cloud Build-backed signed SLSA verifier evidence for separate **A8** image digest `sha256:6ecd02bdd409a40673e28560f9fa77a642fee898a038d0133aea6f3a6a31cacc` | Not current A2J subject digests; cannot transfer trust by assuming source or artifact equivalence |
| H2M/H2R KMS app signing and `scripts/gateway-attestation.mjs` | Application request/identity-signing paths, scoped and partially staged | **Not** independent OCI build provenance, a trusted builder identity or a package vulnerability risk waiver |

**Result of GitHub-only scan:** no current four-A2J-child independent signed build attestation/verified signer identity was established from the inspected tracked sources. **Remote OCI referrers and owner-private local evidence remain UNKNOWN**, not asserted absent. The A2J owner publisher and A2L scan evidence remain complete and **must not be replayed**.

## Frozen four subjects for future narrow read-only discovery

| Role | Private repository image name | Exact current linux/amd64 OCI child |
| --- | --- | --- |
| Mediator | `oldx-c2-mediator-h2ah` | `sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0` |
| Gateway | `oldx-c2-gateway-h2ah` | `sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478` |
| Backend | `oldx-c2-backend-h2ah` | `sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea` |
| Reader | `oldx-c2-kms-reader` | `sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e` |

Source revision: `ce36252695a94b06322d087255a8709d953f59b5`. Existing frozen [nondeployable proposal](../deployment/four-role/a2j-four-immutable-images-pinned-proposal.json) has `executionAllowed:false` and `production:false`; DO NOT alter the deployable manifest.

## NEW A2N source-only read-only referrers helper — implemented, NOT executed on owner WSL
- [Source](../scripts/step05-a2n-four-referrers-readonly.py), **Git blob** `f3e6f2531b4b1d83aec5f07d9e28a8e9c30d5ffc`; original uploaded at commit `61b0be51670beff6d9d58a4e8b7a2b702b59ccf8`.
- [Nine focused offline test cases](../scripts/step05-a2n-four-referrers-readonly.test.py), **Git blob** `9628dcd1edc9beb1eb78734f80a0a413214e93ea`; uploaded at commit `fd47f5da885bb38be59d8f6002066102bc9f3127`.
- Development environment **AST syntax PASS; actual nine offline tests PASS**; GitHub source and test **blob readback exact-match PASS**. The tests mocked all HTTP/SDK paths and **did NOT access a private registry, gcloud, Docker, IAM, Firebase or Cloud**.
- Requires an **exact new** opt-in flag `--owner-approve-a2n-four-current-a2j-referrers-readonly`; otherwise prints `DEFAULT_OFF_NEW_DISTINCT_A2N_OWNER_READ_APPROVAL_REQUIRED` and exits without token/HTTP.
- When separately approved and run on **owner's native root OLDX WSL**, reuses only the existing pinned native `gcloud` and isolated owner config for one access token (never printed) and makes at most **four fixed HTTPS GET** requests to the OCI 1.1 `/v2/{project}/{repo}/{image}/referrers/{subjectDigest}` resource. Bounded JSON response 1 MiB, no redirects, no retry, no body/token/log leakage, no HTTP POST/PUT/DELETE, no build/push/pull/scan/sign. Credential refresh may update the **existing SDK local token cache**; that is not a Cloud-resource mutation.
- Only prints one **non-secret descriptor count + artifactType hints** per role. Type hints do not cryptographically verify anything: `signature_hints` and `attestation_hints` are not PASS; **even 200 with zero returned descriptors does not prove absence of legacy-tag attestations**. HTTP 401/403 means access blocked/unknown; HTTP 404/405 means endpoint missing/unsupported/unknown, **not proof no signing**. On first unknown error STOP, no automatic retry.
- OCI 1.1 [referrers distribution API](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers). Sigstore [verification](https://docs.sigstore.dev/cosign/verifying/verify/) and SLSA [verification of artifacts](https://slsa.dev/spec/v1.0/verifying-artifacts).

**Status now:** `A2N_GITHUB_SOURCE_INVENTORY=COMPLETE`; `A2N_OFFLINE_TESTS=9_PASS`; `A2N_REMOTE_REFERRERS_DISCOVERY=NOT_AUTHORIZED_NOT_RUN`; `A2N_SIGNED_PROVENANCE=UNVERIFIED`.

## One owner decision before the next read-only remote operation
**Proposed finite approval, NOT granted by source-only "continue" instruction:**
> Authorize one execution of the hash-pinned A2N helper on existing root OLDX-Ubuntu-24.04 to obtain the current configured owner token privately and read at most four exact A2J OCI child-digest referrers metadata indices; no scans, image reads/pulls/builds/pushes, signing, IAM/Cloud Run/Firebase/secret/billing mutations or production activation. It may refresh existing local SDK auth cache. Stop on first unexpected result, no automatic retry, and only publish sanitized counts/status. Existing A2J/A2K/A2L markers remain preserved.

If owner accepts, generate **one** hash-guarded WSL runner which first tests the two exact Git blobs and executes the new helper with its explicit flag. If valid referrers exist, next phase performs **separately approved trusted signature/attestation verification** for exact four child subjects using pinned trusted key or certificate issuer/identity. Unverified registry metadata is not verification, and creating a signature **now** does not retroactively prove an independently controlled historical build. If no trustworthy provenance exists, decide between a new independently verifiable provenance process and an explicitly documented release HOLD; no fake SLSA level or broad CVE waiver.

**All G2/G4/G8, provenance and private hosted acceptance remain HOLD. Production OFF/NO-GO.**

## Owner decision — 2 December 2026, after A2N source-only review: ONE read-only remote discovery APPROVED

Owner explicitly replied **"ha manjuri chhe"** to the immediately preceding request for **one** narrow A2N private registry metadata check. This supersedes the prior **NOT AUTHORIZED** state for **this exact action only**. Approved:
- One owner-executed hash-verified command from root `OLDX-Ubuntu-24.04`, with the already-known pinned `gcloud` binary and isolated account `yasminparmar087@gmail.com` in `oldx-staging`. A local cached access-token refresh may occur; no token printed.
- Run only nine new focused offline tests and AST/hash checks first, then the unmodified exact A2N script Git blob `f3e6f2531b4b1d83aec5f07d9e28a8e9c30d5ffc`, paired with test Git blob `9628dcd1edc9beb1eb78734f80a0a413214e93ea`. Pin commit `155ceb2c23a3f72da2cc98b0cc1a0ce878db3338` which contains both files and was verified on the `security-hardening-review` branch before this approval.
- Up to **four exact immutable current A2J `sha256` child subject** OCI 1.1 referrers metadata **HTTPS GET** requests only, no redirects, retries or resource writes. Output only role, 200/unknown, descriptor counts and type hints. Fail closed and preserve a new private one-shot marker before invoking network/auth.
- **Forbidden:** Docker build/pull/push/re-tag, Syft/Grype repeats, Cosign/signing/attestation creation, Cloud Run changes or traffic, IAM/KMS/Firebase/Firestore/Billing/secret mutations, public ingress or production. Preserve A2J/A2K/A2L old markers/evidence unchanged.
- On any timeout, partial results, 401/403, 404/405, unsupported response or malformed metadata: **STOP, NO AUTOMATIC RETRY**; do not clear new one-shot marker or infer attestation absence from errors/zero counts.

**State at this GitHub update:** `A2N_REMOTE_READ=OWNER_APPROVED_PENDING_OWNER_WSL_EXECUTION`, not `PASS` or `NO_SIGNATURES`. `A2N_SIGNED_BUILD_PROVENANCE=UNVERIFIED`; `STEP05=ACTIVE`; `G2/G4/G8/SECURITY/HOSTED=HOLD`; `PRODUCTION=OFF`. A new approval will be required for any later signature cryptographic verification or new build/provenance generation.

## Owner actual WSL A2N result — 2 December 2026 ~23:05 IST — one-shot CONSUMED; first OCI response 200, schema/array STOP

Owner root WSL screenshot after exact approved hash-pinned command shows `A2N_GITHUB_SOURCE_HASHES=PASS`, `A2N_PYTHON_SYNTAX=PASS`, nine new offline tests `Ran 9 tests ... OK`, `A2N_FOCUSED_TESTS=PASS`, and `A2N_ONE_SHOT_MARKER=CONSUMED`. After `A2N_READ_ONLY_REGISTRY_DISCOVERY_START`, script printed `STOP_A2N_NO_AUTO_RETRY_REFERRERS_DESCRIPTORS_INVALID` and `A2N_PROVENANCE=UNKNOWN_SECURITY_HOLD_PRODUCTION_OFF`. It did **not** print `A2N_COMMAND_EXIT_SUCCESS` or any `A2N_MEDIATOR_HTTP=200 ...` role line. Therefore **A2N remote check did not complete**; DO NOT RETRY, reset, or delete the A2N one-shot marker. Earlier successful A2J build/push and A2L scans do not repeat.

**Exact source-order inference from frozen `scripts/step05-a2n-four-referrers-readonly.py`:** the first role was **Mediator**. After receiving its first response with status **200**, the `summarize_index` function parsed valid JSON, found `schemaVersion==2` and `mediaType==application/vnd.oci.image.index.v1+json`, but rejected the `manifests` value because it was **not a JSON list OR had more than 200 elements**. The screenshot does not reveal which case, the actual `manifests` representation, or whether a referrer/attestation exists. Since the error occurred before the first Mediator summary, the source loop **did not reach Gateway, Backend or Reader**. The private response body was not printed or persisted, so none can now be analyzed offline from the old script. It is incorrect to label `0 REFERRERS`, no signatures, all four checked, or `A2N PASS`.

OCI Distribution Spec 1.1 says an empty valid referrers index should return `manifests: []`; Artifact Registry docs support OCI 1.1, but these public sources do not establish the exact private returned field shape. This is a **format or guardrail mismatch**, not established image corruption. [OCI Distribution Spec](https://specs.opencontainers.org/distribution-spec/) and [Artifact Registry protocol](https://docs.cloud.google.com/artifact-registry/docs/reference/docker-api).

**Next only:** source-only design a separate **A2O single-Mediator referrers response-shape diagnostic** reporting only `manifests` missing/null/list/other and bounded descriptor count / top-level safe-type booleans, never raw content/token. No more than *one* new fixed subject GET after a **new explicit owner consent**, with fresh one-shot marker created before first auth/GET, no retry/redirect, only sanitized statuses; do not rerun A2N. If the actual array is too large, investigate bounded pagination/approved metadata filters; if absent/null, classify provider response deviation without silently treating as empty. G2/G4/G8/provenance/hosted HOLD, production OFF. **Current `A2N=CONSUMED_PARTIAL_STOP`, `A2O=SOURCE_ONLY_NEXT`.**
