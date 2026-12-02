# Bajuto Step05 A2O — A2N consumed partial STOP: Mediator OCI referrers response shape

**Date:** 2 Dec 2026 (owner screenshot ~23:05 IST) | Branch `security-hardening-review` | **source-only preparation, not remotely executed** | Production OFF.

## ACTUAL A2N owner result — do not repeat

Owner's `OLDX-Ubuntu-24.04` root terminal screenshot shows `A2N_GITHUB_SOURCE_HASHES=PASS`, `A2N_PYTHON_SYNTAX=PASS`, **9/9 new offline tests PASS**, `A2N_ONE_SHOT_MARKER=CONSUMED`, then `STOP_A2N_NO_AUTO_RETRY_REFERRERS_DESCRIPTORS_INVALID`, `A2N_PROVENANCE=UNKNOWN_SECURITY_HOLD_PRODUCTION_OFF`. The marker was successfully created and must **NEVER be removed or reused**. `A2N_COMMAND_EXIT_SUCCESS` did **not** appear.

From frozen A2N source `scripts/step05-a2n-four-referrers-readonly.py`, the first GET was for **Mediator** and HTTP status had to equal **200**, the JSON had to parse, `schemaVersion==2` and `mediaType==application/vnd.oci.image.index.v1+json` had to pass, before the `REFERRERS_DESCRIPTORS_INVALID` guard ran. Its exact condition is `manifests` **not a JSON list** or **list length greater than 200**. The script printed no Mediator completion and made **no Gateway/Backend/Reader GETs**. It did not retain raw response JSON; cannot conclude which shape, referrer presence/absence, signing, or independent provenance. Does not invalidate separately verified four-image A2J publication or A2L scans.

[OCI Distribution Specification](https://specs.opencontainers.org/distribution-spec/) requires `manifests: []` for an empty referrers index, and [Google Artifact Registry supports OCI Distribution 1.1](https://docs.cloud.google.com/artifact-registry/docs/reference/docker-api). That is expected behavior, not evidence that the private response was compliant. **Do not treat `HTTP 200` as an attestation and do not turn a missing/null list into an empty list.**

## Distinct A2O source-only correction prepared

Only a **single already identified Mediator referrers shape** needs checking before discussing any other role. Added:

- `scripts/step05-a2o-mediator-referrers-shape-readonly.py`; Git blob **`53a29b85761642bb64626295b800b64b75d51544`**, commit `14b27b67f05e5734c168bc2134dd4531b85edd3e`.
- `scripts/step05-a2o-mediator-referrers-shape-readonly.test.py`; Git blob **`d0b950cefc526b9d520ef39d3c0481ee3c7bd2f0`**, commit `e3267b3d4260f1b2955d62251a21800db7affdf1`.
- Both exact blob hashes read back from GitHub and matched tested local source. **Nine new focused offline tests actually PASS** and Python bytecode syntax check PASS (no auth, network, registry or gcloud invoked locally).

The new runner is **DEFAULT OFF** unless passed `--owner-approve-a2o-one-mediator-shape-readonly`; expects the prior consumed A2N marker and fresh distinct A2O marker, root owner and private 0600 mode. Reuses existing native WSL `gcloud` SDK isolated account token (never printed), and can do **at most one** new HTTPS GET to **only** current A2J Mediator child digest `sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0`; **no redirects, no retries**. It reports only whether `schemaVersion`/OCI index mediaType are expected and `manifests` is missing/null/list/object/string/other, and a bounded count or `GT_200`; does **not** print response body, descriptor digest, signature, secret, token or private image content. This distinguishes the two cases that A2N rejected without silently treating bad structure as empty. No Docker, Syft, Grype, signing, builds, image pulls/pushes, Cloud Run, IAM, Firebase, KMS, billing or production writes.

## Decision boundary

**A2O is SOURCE_READY_NOT_AUTHORIZED.** The user's prior `ha manjuri chhe` authorized only **one A2N four-role referrers call set**, and that **A2N attempt is consumed**. New network/auth access to the first URL in A2O is a **separate request** and requires fresh explicit consent. An approval should permit exactly one root WSL runner after the nine NEW offline tests and hash checks, with a fresh root-only 0600 **A2O one-shot marker created before auth/GET**. Fail closed on first error, retain marker and logs, no auto retry and no old A2N replay. Even a valid `LIST, 0` is not proof that old legacy tags or other attestation stores are empty or that the four images were signed.

If A2O observes non-list `manifests`, record a provider/response mismatch and assess supported alternate **read-only** discovery or official `oras discover` metadata with fresh consent; if `GT_200`, plan bounded pagination; if `LIST <=200`, create a **new** separately approved narrowed scanner only for what A2N did not finish rather than repeating prior A2N. Do not automatically initiate any of these.

**Current:** A2J four published PASS/no-repeat; A2L four scan PASS/18 HIGH 12 CVE unresolved; A2N consumed partial STOP; A2O source-only prepared; independent provenance, G2/G4/G8, hosted and production HOLD/OFF.

## Owner decision — 2 December 2026 — A2O one-Mediator read-only shape GET APPROVED; execution pending

Owner explicitly replied **"ha manjuri chhe"** to exactly one separate A2O **Mediator-only OCI referrers response-shape metadata GET**, after the already-consumed A2N first-Mediator format STOP. This grants **one NEW narrowly scoped root WSL operation**, **not an A2N retry**. A2N marker remains consumed. Approved boundaries:

- Source pinned to immutable Git commit `e3267b3d4260f1b2955d62251a21800db7affdf1`. Frozen source script `scripts/step05-a2o-mediator-referrers-shape-readonly.py` Git blob `53a29b85761642bb64626295b800b64b75d51544`; nine-test file `scripts/step05-a2o-mediator-referrers-shape-readonly.test.py` Git blob `d0b950cefc526b9d520ef39d3c0481ee3c7bd2f0`. Both read back at pinned revision and MATCH verified hashes.
- Before any auth/network: hash-verify exact pinned source/test files, AST-check, run **nine only new offline tests**, assert old A2N marker present and root-private, new A2O marker absent; atomically create separate root-owned 0600 `/root/.oldx-step05-a2o-mediator-shape-once-20261202` marker with fsync. No old marker deletion/reset.
- After marker consumption: use the existing WSL-native isolated Google Cloud SDK auth, at most **one HTTPS GET** for the **Mediator A2J child digest** `sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0` at its fixed OCI 1.1 referrers URL. Output only bounded booleans `schemaVersion==2`, `OCI index media type`, `manifests` shape missing/null/list/object/string/other, and list count 0..200 or GT_200. No raw token or JSON. Local SDK auth cache may refresh. No redirects/retries.
- **Not authorized**: Docker builds, pulls, pushes, Syft/Grype, Cosign/signatures/attestations, other role GETs, Cloud Run/IAM/Firebase/KMS/Billing/network changes, production release. On partial/STOP, preserve new marker and do NOT rerun; independently diagnose and seek new approval for any materially different operation.

**State NOW:** `A2O_OWNER_APPROVED_LOCAL_RUN_PENDING`; A2O real registry status unknown; cryptographically verified provenance UNKNOWN. `STEP05=ACTIVE`, `PRODUCTION=OFF`, G2/G4/G8/hosted/security/provenance HOLD.

## 2 Dec 2026 ~23:12 IST — Owner actual A2O single-Mediator response-shape GET SUCCESS; prior failure explained

**Owner WSL terminal screenshot** demonstrates:
```text
A2O_GITHUB_SOURCE_HASHES=PASS
A2O_PYTHON_SYNTAX=PASS
Ran 9 tests in 0.002s
OK
A2O_FOCUSED_TESTS=PASS
A2O_ONE_SHOT_MARKER=CONSUMED
A2O_MEDIATOR_READ_ONLY_START
A2O_SCHEMA_VERSION_2=True
A2O_OCI_INDEX_MEDIA=True
A2O_MANIFESTS_SHAPE=NULL
A2O_MANIFEST_COUNT=NOT_APPLICABLE
A2O_ONE_MEDIATOR_HTTP_READ=COMPLETE_SHAPE_ONLY
A2O_SIGNATURE_AND_BUILD_PROVENANCE=UNVERIFIED
A2O_NO_WRITES_NO_SCANS_NO_DOCKER_PRODUCTION_OFF
A2O_COMMAND_EXIT_SUCCESS
```

**Interpretation:** The *one* Mediator OCI v1.1 referrers GET returned HTTP 200 with parseable schema-v2/OCI-index-mediaType JSON containing `"manifests": null`. This **exactly explains** original A2N `REFERRERS_DESCRIPTORS_INVALID` guard rejecting a non-list `manifests` value. `null` is NOT an OCI-spec-compliant empty array `[]`; it is **not proof** of zero referrers, no signatures, or trusted build provenance, and is not a reason to rebuild/push images. Current independent signed A2J provenance is **UNVERIFIED**. Source-specific result pertains **only to Mediator**; no new Gateway, Backend, or Reader registry calls.

External cross-check (source-only): [OCI Distribution Spec 1.1.1](https://specs.opencontainers.org/distribution-spec/) says an empty referrers result MUST have an empty manifest list, and [oras-dotnet issue #398](https://github.com/oras-project/oras-dotnet/issues/398) (opened June 25 2026) describes another registry returning `"manifests": null` instead of `[]` and clients handling it poorly. That is a **similar class of interoperability discrepancy**, not proof that the cause at this private Artifact Registry instance is identical or that it has no referrers.

**One-shot disposition:** A2N `/root/.oldx-step05-a2n-four-referrers-readonly-once-20261202` **CONSUMED PARTIAL STOP**, A2O `/root/.oldx-step05-a2o-mediator-shape-once-20261202` **CONSUMED SUCCESS**. Preserve BOTH markers. DO NOT rerun A2N/A2O, delete marker, re-fetch Mediator same endpoint, or re-run earlier A2J builds/pushes or A2L Syft/Grype.

**Fastest distinct next path (A2P proposal, source-only; NOT approved/executed):** Instead of repeating OCI `/referrers`, use Google Artifact Registry's **separate official** Attachments List API to query metadata associated with the four exact immutable A2J image targets. Docs: [attachments.list](https://docs.cloud.google.com/artifact-registry/docs/reference/rest/v1/projects.locations.repositories.attachments/list) (REST GET with optional `target` filter, `artifactregistry.attachments.list` permission and pagination) and [gcloud artifacts attachments list --target](https://docs.cloud.google.com/sdk/gcloud/reference/artifacts/attachments/list). Distinct provider API, can be batched into one bounded owner-executed read-only operation with no Docker/Syft/Grype or image-content transfer. Scope and fresh owner consent required before any additional private-cloud read, and results need strict target/digest/page completeness validation. The Attachments API covers artifacts represented as Artifact Registry attachments; zero attachments does **not** prove absence of other signature channels (legacy Cosign tags, OCI referrers, off-registry provenance), and even nonzero listings are not cryptographically verified signatures.

**Current:** `A2O=CONSUMED_SUCCESS_NULL_MANIFESTS`, `A2P=SOURCE_ONLY_OPTION_NOT_AUTHORIZED`, `STEP05=ACTIVE`, `A2J_PUBLISH/A2L_SCANS=COMPLETE_NO_REPEAT`, `G2/G4/G8/PROVENANCE/HOSTED=HOLD`, `PRODUCTION=OFF`.
