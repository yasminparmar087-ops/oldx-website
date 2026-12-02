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
