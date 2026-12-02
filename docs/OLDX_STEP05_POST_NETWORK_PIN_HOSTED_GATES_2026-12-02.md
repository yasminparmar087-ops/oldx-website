# Bajuto Step 05 — Post-network source pin and remaining hosted gates (2 December 2026)

## New SOURCE-ONLY change (no cloud operation)

The owner had previously performed the authorized one-shot `oldx-staging` network creation. Owner WSL output positively verified project overlap preflight (42 current project ranges, no overlap identified), custom VPC `oldx-c2-staging-private-vpc`, `asia-south1` subnet `oldx-c2-staging-asia-south1` `10.80.72.0/24`, `privateGoogleAccess:true`, post-create VPC/subnet exact identity PASS. See [owner creation receipt](OLDX_STEP05_PRIVATE_STAGING_VPC_SUBNET_OWNER_CREATED_VERIFIED_2026-12-02.md). **Do not create/describe/retest these again to reproduce the same proof.**

This change updated **only six identity field sites** in `deployment/four-role/manifest.json` (ten literal placeholder occurrences):
- `network.vpc` → `oldx-c2-staging-private-vpc`.
- `network.subnet` → `oldx-c2-staging-asia-south1`.
- Four separate role `cloudRunServiceTemplate.spec.template.metadata.annotations["run.googleapis.com/network-interfaces"]` JSON strings → the same VPC/subnet pair.

GitHub readback of the resulting source verified 4/4 role annotations decode to exactly these names and each role's `OLDX_H2AH_ENABLED="false"`. The source-only patch was checked using a strict original-versus-new normalized JSON comparison: **no other manifest JSON values changed**. The entire `executionAllowed:false`, `ingress:"internal"`, `vpcEgress:"all-traffic"`, `publicAccess:false`, pending image child digests, unknown service URLs/revisions, trust/config/cursor secret versions, invoker gates, rollout/approval policy and Node runtime remain unchanged. **No Node execution, Docker, registry, Cloud, IAM, CI or deployment tests were performed.** Network source identities are pinned, **but hosted network connectivity is not verified**.

## Keep these completed gates closed (NO REPEAT)

- A2J four Linux/amd64 local default-OFF role builds, isolated UID65532 runtimes (health200, Product503), exact cleanup/removal PASS, original frozen evidence/markers consumed.
- Compute API enabled exactly once, owner-verified.
- Old `default` VPC/subnet prefix/PGA/firewall inventory; no need to touch or modify legacy default network.
- New dedicated VPC/subnet+PGA one-shot `PRIVATE_STAGING_NETWORK_CREATED_VERIFIED`; marker consumed.
- Four H2AH service-name NOT_FOUND_OR_NOT_VISIBLE reads; those were under the then owner/account permission view and cannot prove current hosted readiness.
- Existing separate H2W private OFF Gateway, KMS H2M/H2R signed key version and Gateway access, H2AG separate Reader service account and exact KMS reader roles.

## Genuine new Step05 hosted acceptance dependencies (no artificial A2K replay)

1. **Cloud Run service agent/runtime identities and deploy permissions.** Same-project Direct VPC egress ordinarily relies on the Cloud Run Service Agent's pre-existing `roles/run.serviceAgent`, plus a deploying principal's `roles/run.developer` and `roles/iam.serviceAccountUser` for each configured identity. **Do not automatically grant `roles/compute.networkUser` to the four application SAs**: first distinguish deployer vs service agent vs runtime identity, and check effective scopes/conditions. Historical H2Z direct project IAM v3 read returned counts and a conditional binding, but **did not verify this exact current service-agent binding**. New permission assessment must be separately scoped and read-only before IAM mutation. Source roster is in the existing manifest; no SA recreation.
2. **Private routing, DNS and egress e2e.** `privateGoogleAccess:true` does not prove run.app internal-to-internal reachability. The configured `internal` ingress requires the source's correct project VPC path, DNS resolution and Invoker IAM. With `all-traffic` and **no NAT**, private Google APIs may work while public dependencies may be blocked; document exact required destinations (Firebase Auth/Firestore/KMS/Google APIs, known HTTP origins), needed DNS and route policy, and avoid automatically enabling Cloud NAT/public ingress. Custom VPC implied deny ingress is not a proof of effective hierarchical policy or service-to-service health.
3. **Images and source provenance.** All four new role `UNKNOWN_NEW_CHILD_IMAGE` digests and `UNKNOWN_REAL_RUN_APP_URI`/revision placeholders remain unfrozen. A2J only proved locally built Docker IDs (`LOCAL_DOCKER_ID_NOT_PUBLISHED_OCI_PROOF`), not Artifact Registry published, pinned child digests/independent attestation. Before Cloud Run deployment: one tightly bounded immutable source->OCI publication + target-specific security/provenance proof, with distinct owner approval. Do not rebuild the old four A2J images or rerun old unrelated scans; publishing new immutable images is a genuinely new release task.
4. **Runtime config, per-role secret mounts and invoker edges.** Owner-held numeric secret versions and independent trust controller still require proof; never invent, switch to latest or broaden project-wide Invoker. Existing Firebase/KMS/ledger adapters are already source-implemented, not reason to recreate them.
5. **Private hosted OFF verification, then approved enabled synthetic acceptance.** Separate approvals for first new private Cloud Run deployment, readonly effective IAM/config verification and isolated OFF HTTP; then bounded 2-actor, 1 Product/1 photo, 20 request, 24 read, 6 sign synthetic staging lifecycle with strict cleanup and recovery. Production remains OFF/NO-GO; G2/G4/G8/security/hosted HOLD.

Official sources:
- https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc
- https://docs.cloud.google.com/run/docs/securing/private-networking
- https://docs.cloud.google.com/run/docs/configuring/networking-best-practices

## Next exact safe action

Perform **one** consolidated *source-only* evaluation of existing `roles/run.serviceAgent` evidence and whether a narrow new read-only project IAM role projection is truly required, plus DNS/egress destination assumptions. If current evidence cannot resolve the service-agent question, request owner approval for **one minimal read-only service-agent identity/role existence query**. Never re-run full H2Z project IAM historical snapshot or adjust IAM blindly. No new cloud mutation is authorized by this source pin. Prefer Codex for genuinely multi-file Docker/registry/source-provenance tooling once the missing inputs are explicit, not for re-running completed local builds.

## 2 Dec 2026 ~19:51 IST — Cloud Run Service Agent direct role PRESENT_UNCONDITIONAL (owner actual read-only PASS)

The owner ran the **single new targeted** WSL-native isolated SDK project IAM policy read, projecting only whether the exact same-project Google-managed Cloud Run service-agent principal `service-38472235077@serverless-robot-prod.iam.gserviceaccount.com` is a member of `roles/run.serviceAgent` at project `oldx-staging`. Terminal screenshot shows:

```text
PROJECT=oldx-staging
IAM_POLICY_VERSION=3
SERVICE_AGENT_RUN_ROLE=PRESENT_UNCONDITIONAL
IAM_CHECK=READ_ONLY_FINISHED
IAM_CHANGES=NONE
PRODUCTION=OFF
```

**Conclusion:** The named Service Agent has a directly present, unconditioned `roles/run.serviceAgent` binding on the project in the owner-read snapshot. The specific *missing service-agent role* hypothesis is **resolved**; do NOT grant duplicate `roles/run.serviceAgent` or `roles/compute.networkUser` to application runtime identities based on the old H2Z 403. Prior H2Z direct project binding-count read and this new exact role-membership projection serve distinct purposes and need **NO repeat**. The snapshot does not prove the deployer can `iam.serviceAccounts.actAs` on all four runtime SAs, confirm service-agent effective permissions under org policy, or establish VPC routing/health. No IAM policy was changed. This is owner-host screenshot evidence; no assistant cloud mutation.

**Release dependency update:** Service-agent *direct role membership* ✅ (closed); dedicated VPC/subnet/PGA ✅ (previously closed); A2J four-role local OFF runtime ✅ (previously closed). **Still open**: (a) actual deployment identity and service-specific `iam.serviceAccounts.actAs`/deployment scope; (b) trusted numeric version config/trust/cursor mounts and scoped Invoker; (c) four new immutable published Linux/amd64 OCI child digests plus independent provenance/security verification — local A2J image IDs are not substitutes; (d) private route/egress and internal-only HTTP runtime; (e) enabled bounded synthetic seller/buyer acceptance, G2/G4/G8/security/production HOLD. Avoid any broad re-audit of project IAM or repeated Docker/npm/Cloud probes. Official references: https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc , https://docs.cloud.google.com/run/docs/configuring/services/service-identity .

## 2 Dec 2026 — H2AJ registry reuse caution (important no-repeat correction)

A deeper **GitHub source-history** audit recovered an older actual, successful four-image registry push: [H2AJ owner actual PASS](OLDX_STEP05_H2AJ_OWNER_ACTUAL_FOUR_IMAGES_REGISTRY_PASS_2026-11-28.md). At source revision `f567aa6ccef7a71b6032dc1bdb9f2bcf0a8587d4`, four PRIVATE Linux/amd64 **child digests were already published** and verified *at that time*:

| Role | H2AJ historical child digest |
|---|---|
| Mediator | `sha256:01b5d063a7836e736dda0d0f7fc32a2a78ee39bcee64d3ef3ccc22de10e6cfbe` |
| Gateway | `sha256:921fbf4ff71b918c479e4a786868368640a494c16da08e54192f25e14dc1ec4d` |
| Backend | `sha256:01ae540aa88ad0e3a6888994dd41b6b02b9d934a7a1d2e455f44b194f033b941` |
| Reader | `sha256:822e2592b1010bfa94a1fe5bc75003712485abae0369f5252ece3863723eb077` |

**Those old image builds/pushes must NOT be repeated**. The older H2AK scan/OFF-health one-shot was **CONSUMED PARTIAL** after Mediator, due cleanup masking the original error; do not label all four images scanned or checked. See [H2AK precise partial](OLDX_STEP05_H2AK_CONSUMED_MEDIATOR_CLEANUP_MASKED_H2AL_READ_ONLY_DIAG_2026-11-28.md).

The **CURRENT A2J local PASS** is sourced from `ce36252695a94b06322d087255a8709d953f59b5` (2 Dec), not H2AJ's earlier `f567...`. The exact GitHub `compare/f567aa6c...ce362526` reports 140 commits ahead and includes **material changes** to all four `deployment/four-role/Dockerfile.*`, their `.dockerignore` files and `functions/staging-marketplace/four-role/server.mjs`. It therefore does **not** establish binary/source equivalence between earlier H2AJ registry images and the fixed A2J runtime. **Do not fill manifest's `UNKNOWN_NEW_CHILD_IMAGE` with H2AJ digests without an explicit signed source-version equivalence and target risk check.** Conversely, do not reflexively rebuild/re-push four images that are already present for older immutable source. First execute **one narrow source-only Docker COPY/build-context + entrypoint compatibility diff** from frozen H2AJ against verified A2J and choose evidence-backed reuse or one truly distinct current-source image publication. No one-shot runner or Cloud mutation is authorized by this documentation update.

Conclusion: **historical published four-image evidence PASS**; **current-source matching hosted four-image provenance still OPEN**. This is a version-compatibility gate, not a claim that four private registry images never existed.


## 2 Dec 2026 — Targeted historical H2AJ vs A2J source compatibility check: old images NOT interchangeable by default

A *source-only* exact GitHub read of the immutable H2AJ built source `f567aa6ccef7a71b6032dc1bdb9f2bcf0a8587d4` and the later A2J owner-verified source `ce36252695a94b06322d087255a8709d953f59b5` compared the **five decisive files** directly, not only commits/metadata:
- `deployment/four-role/Dockerfile.mediator`: CHANGED.
- `deployment/four-role/Dockerfile.gateway`: CHANGED.
- `deployment/four-role/Dockerfile.backend`: CHANGED.
- `deployment/four-role/Dockerfile.reader`: CHANGED.
- `functions/staging-marketplace/four-role/server.mjs`: CHANGED.

One representative Dockerfile: historical `COPY --chmod=0444`; later `COPY --chmod=0555` and explicit `ENV OLDX_H2AH_ENABLED=false` were added, with additional COPY policy differences. The HTTP server's later version adds fail-closed `bound()` state handling and new bounded graceful shutdown function; the older version lacks those exact safety/cleanup semantics. Consequently, H2AJ images cannot be **asserted** to contain or prove the patched A2J executable semantics, even though their registry manifests are real and immutable. **Do not silently deploy the old four H2AJ digests as A2J-compliant code.** Their publication and old source provenance remain PASS (NO REPEAT), but the A2J fixed source is a separate release candidate.

This targeted compatibility finding justifies preparing **a source-pinned new four-image publication** for the corrected current source *only after separate explicit Owner approval and a new distinct one-shot plan*. Such future builds are **not** repetitions of H2AJ (they must have a new source revision, digest and child provenance), but should reuse existing frozen bases, package lock, COPY manifest, installed tools, A2J PASS evidence; avoid rerunning A2J health/replay suites, old image scans, KMS/IAM or registry searches. Only changed-scope security/provenance checks apply. No build/push/Cloud write has been done during this comparison; `executionAllowed:false` remains unchanged.

**Next pre-publication preparation (source-only):** one Codex batch to generate a SHA-guarded, zero-default OFF four-role immutable build/push plan against the exact A2J fixed source and one new release receipt protocol; no execution until independently authorized. Verify project, four distinct role targets, locked package/entrypoint, local / OCI child mapping, exact one-shot markers and rollback; do not invent output digests.
