# Step05 final managed custom-base approval packet

**Submission HOLD pending fresh exact owner approval. Product and Production OFF.** This packet covers one base-only build and, on success, one immutable image in the existing private staging Artifact Registry repository. It authorizes preparation only. IAM, four-role builds, staging rehearsal, deployment and activation are outside the build approval.

## Validation retained

GitHub run 48386488314, job 148598302513, completed at source `8b52f88693ec9c9aae6a4fe1ce247c8b981091de`. With four CPUs, 15,602,905,088 available memory bytes and 94,456,160,256 available Docker disk bytes, it completed the network-disabled Docker build and Node link, all in-recipe ELF checks and the read-only, network-none linux/amd64 UID/GID 65532:65532 Node v24.24.0 smoke. The compile instruction took 6276.8 seconds. The materials receipt is `02077afa4d6de575e89f4a4eb83ab847dea775b32de29013d827f5ef2362b2b0`. The local image config ID is `sha256:b66863259bf82af4238caddfafb24df2006cec716d79b4027d433722d6c139b5`. Managed publication and independent provenance are still pending. [Issue #17 validation receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7573221385) · [GitHub job](https://github.com/yasminparmar087-ops/oldx-website/actions/runs/48386488314/job/148598302513)

The scratch image assembles its bundle at `/etc/ssl/certs/ca-certificates.crt` and lacks the compiled default directory `/usr/lib/ssl/certs`. The final stage explicitly sets `SSL_CERT_DIR=/etc/ssl/certs`, and the smoke requires that setting, the existing bundle setting and directory accessibility. The unpack and compile instructions and all 125 Debian packages plus the Node source are byte-identical to the hosted validation.

The focused offline test extracted the locked Debian CA package after verifying its SHA-256 and recreated the bundle using the recipe's exact sort and PEM normalization. Bundle SHA-256 is `e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7`. Host OpenSSL accepted bundled ISRG Root X1 and rejected an unrelated self-signed fixture with error 18 using the bundle as its only trust source. Host Node v24.22.3 with `--use-system-ca` loaded 148 distinct fingerprints in both cases, including ISRG Root X1 and excluding the fixture. A deliberately absent directory reproduced the warning. The corrected directory produced empty stderr. Full compilation was reused, and final-image smoke and independent TLS verification are still required on the managed candidate.

## Exact managed request

| Binding | Value |
| --- | --- |
| Source branch and commit | `step05-v2-base-final-source` at `7475a9e6fbed8ea8206ec49c92166620ba3a261c` |
| Attempt | `5e85291d27f349c6` |
| Project and location | `oldx-staging`, `asia-south1` |
| Worker | Default hosted pool, `E2_HIGHCPU_8`, 100 GB, four compile jobs |
| Builder | `oldx-step04-build@oldx-staging.iam.gserviceaccount.com` |
| Time limits | 540s acquisition, 10200s build and smoke, 10800s overall, 600s queue TTL |
| Destination | `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base:v2-base-7475a9e6fbed-5e85291d27f349c6` |
| Exact request SHA-256 | `b6ca7e3dcd02b2f589fcf59bf1f40fe159207f9012c69e78815d40cde99a501a` |
| Proposal SHA-256 | `03351af4a04763ee72c4126ea69249e25a6c214f8196e583484955fcdc5110c6` |
| Closure SHA-256 | `196c1e9c4e964ba50e1c511f96a55e790a97cde3c9b201e332bd5ff870ba6b34` |
| Signed input lock SHA-256 | `3d6e02ef96b619524828ba3d8b75eff855063ed189a22e035ef1ab7ede2e3158` |
| Expected new materials receipt SHA-256 | `a9253db623e0e56457abbb922aefbf967a420cf9e55a80d1f8e9681979d18680` |
| Recipe renderer SHA-256 | `912363039711e0e653f849e4168d59f297f6720ddaf76625d110e3c1d475ff7c` |
| Freshness and PAB helper SHA-256 | `a5990d89a63c6737628d22e4a759cd857327a32f086219694dbc9e059b05bb30` |
| Owner launcher SHA-256 | `5cba832246e25ab1706dda6cdb552823b7a4e94fb77ce06c4946cf9ef77a25a0` |
| Independent verifier SHA-256 | `923b280cbb9d7c6eb63b12aa309331c8c924ab78dfc25b69514312d8a7dda08a` |

The offline Docker and smoke step has 65m23s beyond the observed compile instruction. The two step limits sum to 10,740s, leaving 60s beyond the combined limits within the overall bound. Google documents a 24-hour maximum. The worker has 8 GB advertised memory, below the GitHub validation runner's measured available memory. Its full build time and peak memory remain unmeasured. At Google's published Mumbai regional rate of US$0.016224/minute, 180 minutes is about US$2.92 in worker charges, before any logging, registry, scan, network charges or tax. The 100 GB build disk is within the listed included amount. [Cloud Build schema](https://docs.cloud.google.com/build/docs/build-config-file-schema) · [Regional pricing](https://cloud.google.com/build/pricing-update) · [Worker specs and disk pricing](https://cloud.google.com/build/pricing)

The raw request binds the worker, bootstrap and frontend digests, absolute staged Dockerfile, package and smoke pins, GitSource, managed VERIFIED provenance, shared build volume, output tag and all timeout values. The offline renderer reproduced its exact bytes and both shell steps passed syntax checks. [Exact request](../deployment/four-role/v2-custom-base-final-request.json) · [Proposal and per-file pins](../deployment/four-role/v2-custom-base-build-proposal.json)

## Journal custody and authority

Keep both consumed owner journals and their approvals intact. The new launcher checks saved claim, request, intent and acknowledgment bindings before it retrieves credentials. The prior terminal failures and tag absences are retained from the owner receipts. No historical probes are needed.

| Consumed Build ID | Request SHA-256 | Acknowledgment SHA-256 |
| --- | --- | --- |
| `6d0d10f6-8dfe-4634-80d7-ffa89ab00c86` | `3745fee880d542666675fde8e5baab026c50952daafbdb1bce97f0a576875940` | `ac86d89022d4fcde3a9e64849fffd93d51fa65053c129ea6b56034863f867482` |
| `d75888c8-d6f8-44cb-b8db-497c6b8314f3` | `b44ef1426fdbaaa278f7a4be5ead464bbe1d2f9fbe768e4b87b0392d5438615a` | `d39dfa4d70f4274a65712da11e1bd66ecdb3ebcae4b0c089387fe583f4bc66b4` |

[First failure and tag receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7561584866) · [Second failure and tag receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7562714512)

The launcher reuses the bounded PAB alternative for the existing Cloud Build service agent's `iam.serviceAccounts.getAccessToken` on the exact builder and `containeranalysis.occurrences.create` on the exact staging project. Deferral requires a fresh matching HTTP 200 tuple, Allow granted, Deny clear and both PAB and overall `UNKNOWN_INFO`. The five builder decisions must all be `CAN_ACCESS`. Evidence changes stop admission. The remaining preflight checks exact reachable GitSource, four enabled APIs, existing owner permissions, immutable repository identity, new-tag HTTP 404 and bounded Node/Debian security freshness. Separate post-build attribution remains required for both deferred actions. [Prior bounded PAB decision](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7560546197)

## Approval and one-shot submission

The owner-reported `MATERIAL_FRESHNESS / NameError` occurred while decoding the Node release index, before credential lookup or journal claim. The corrected admission helper imports `json`. Use the corrected launcher hash below and a fresh approval comment. The request, GitSource, attempt, and both consumed journals retain their existing bindings. The launcher checks for the new attempt directory and stops if it already exists.

Review the packet and mechanism together. Fresh owner approval must be an exact plain-text Issue #17 comment from `yasminparmar087-ops`, using an open UTC interval of at most 20 minutes.

```text
APPROVE STEP05 FINAL BASE BUILD
mechanismSha256=5cba832246e25ab1706dda6cdb552823b7a4e94fb77ce06c4946cf9ef77a25a0
requestSha256=b6ca7e3dcd02b2f589fcf59bf1f40fe159207f9012c69e78815d40cde99a501a
priorBuildIds=6d0d10f6-8dfe-4634-80d7-ffa89ab00c86,d75888c8-d6f8-44cb-b8db-497c6b8314f3
deferOnlyTwoPabUnknownInfo=true
approvedAt=YYYY-MM-DDTHH:MM:SSZ
expiresAt=YYYY-MM-DDTHH:MM:SSZ
acknowledgedCost=true
```

After approval, run from the owner-root checkout of the **packet** branch `step05-v2-base-hosted-validation` inside that window. Replace `OWNER_COMMENT_ID` with the new approval comment ID.

```bash
printf '%s  %s\n' 5cba832246e25ab1706dda6cdb552823b7a4e94fb77ce06c4946cf9ef77a25a0 scripts/step05-v2-base-final-once.py |
  sha256sum --check --strict - &&
  python3 scripts/step05-v2-base-final-once.py \
    --reviewed-sha256=5cba832246e25ab1706dda6cdb552823b7a4e94fb77ce06c4946cf9ef77a25a0 \
    --approval-comment=OWNER_COMMENT_ID
```

The exclusive new directory is `/root/.local/state/oldx-step05-v2-base-final-5e85291d27f349c6`. It stores the exact approval, request, admission evidence and intent before one Build POST. An uncertain response keeps the marker consumed for read-only reconciliation. There is no automatic retry.

## Post-build acceptance

Read the exact new Build ID and acknowledgment from `004-BUILD_ACCEPTED.json`, then the terminal status and exact tag/result digest. Upon success, hand the independent nonroot verifier private copies of `approval.json`, `exact-request.json`, `002-BUILD_INTENT.json` and `004-BUILD_ACCEPTED.json`, plus the exact Build, signed provenance, raw registry manifest and config, materials receipt, digest-specific Syft and Grype evidence, signed verification receipt and separately approved verification key. Run the pinned `scripts/step05-v2-verify-built-base.py` with the private evidence directory, acknowledgment SHA-256 and approved key SHA-256. Verify exact digest custody, signed Google hosted provenance, locked materials, final runtime linkage and TLS positive/negative behavior, file-to-SBOM reconciliation and current scan disposition. Resolve both PAB action attributions from build-specific evidence. A staging rehearsal and the four-role build each remain separately gated.
