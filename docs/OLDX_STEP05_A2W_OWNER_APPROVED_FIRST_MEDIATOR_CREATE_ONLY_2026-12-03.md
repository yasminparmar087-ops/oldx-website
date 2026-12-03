# Bajuto Step05 A2W — owner approved first private OFF Mediator CREATE ONLY

> **3 Dec 2026 owner-run correction:** The first A2W wrapper STOPPED during two offline tests *before* any A2W marker or Cloud Run CREATE POST. Its A2W runner's 65-character `BODY_SHA` was incorrectly transcribed with an extra leading `c`; the frozen A2V payload's correct SHA-256 is `f6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98`. Corrected A2W runner blob `7fadfc5e24f8d2374d5b75704fe6bb376d38fa25`; corrected eight-test source blob `9e155b8dfa0fc1b77a041b4ecc0045366246f2e4`. Execute only prior failed tests 03+06 before first real create; previously passed six tests need no replay. [Canonical incident and fix](OLDX_STEP05_A2W_PREMARKER_65_CHAR_SHA_TYPO_2026-12-03.md). The old blob IDs below are *historical pre-fix evidence*, not executable recommendations.


**Date:** 3 December 2026 (IST) | **Git branch:** `security-hardening-review` | **Target:** `oldx-staging`, `asia-south1` | **Production/Product:** OFF.

## Owner decision, narrow risk acceptance
In the preceding conversation the owner was asked whether to approve creation of **exactly one** staging-only, private, DEFAULT-OFF Mediator Cloud Run service, with no public access, immutable existing A2J image, min=0/max=1, no overwrite of existing services, possible Cloud Run charges, and current HIGH security findings. The owner replied **"ha manjuri chhe" (yes approved)**.

This constitutes explicit **one-staging-service operational approval** and bounded **OFF-only residual HIGH/provenance risk acceptance for diagnostic containment**; it is **NOT** a general HIGH CVE waiver, signature/build provenance confirmation, permission to activate Product, approval of other three roles, permission to grant IAM, authority to run Firebase writes, or production GO. A2L prior 18 HIGH scanner findings per role, 12 distinct HIGH CVEs and 0 Critical reported, independent build provenance UNVERIFIED are still release HOLD.

## Source and request identity (locked)
- Original [A2W NONDEPLOYABLE source-only approval proposal](../deployment/four-role/a2w-first-mediator-create-only-approval-packet.json) retains historical `executionAllowed:false`, `serviceWriteApproved:false`, `securityRiskDispositionApproved:false`; **do not rewrite old evidence**. This owner-approved follow-up packet is scoped separately.
- [A2W create-only exact one-shot runner](../scripts/step05-a2w-first-mediator-create-only-once.py), Git blob **`7464dc03cdb96b2fce3ea6820c92b13e92343398`**.
- [Eight new A2W mock-only tests](../scripts/step05-a2w-first-mediator-create-only-once.test.py), blob **`3a43019fb6a535b98aa81cb58426ec4486a7904a`**, authored; **NOT YET EXECUTED**, do not say 8/8 PASS until actual owner runner output.
- Frozen [A2V candidate payload builder](../scripts/step05-a2v-mediator-validateonly-once.py), Git blob **`36d5443599eacd2d75f60074c88b431168f2107d`**, previously real-owner local body SHA `cf6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98` and 8/8 A2V focused tests PASS. A2W imports this **unchanged** pinned source instead of rewriting image/network fields. It converts **only** the query from `...serviceId=oldx-c2-mediator-h2ah&validateOnly=true` to **create-only** `...serviceId=oldx-c2-mediator-h2ah`.
- Frozen identity: immutable Mediator A2J Linux/amd64 child `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-mediator-h2ah@sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0`; exact runtime SA `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com`.
- Service body: `INGRESS_TRAFFIC_INTERNAL_ONLY`, `invokerIamDisabled=false`; existing dedicated `oldx-c2-staging-private-vpc` + `oldx-c2-staging-asia-south1`, egress `ALL_TRAFFIC`; `minInstanceCount=0`, `maxInstanceCount=1`, concurrency1; `OLDX_H2AH_ENABLED=false`, 1 CPU / 512Mi, 8080, startup `/healthz`. **No secret volumes, no public IAM grants, no Product traffic tests**.
- Exact REST action: **ONE** `POST https://run.googleapis.com/v2/projects/oldx-staging/locations/asia-south1/services?serviceId=oldx-c2-mediator-h2ah`, **NO** `validateOnly`, `allowMissing`, PATCH, PUT, update, upsert or fallback; 409 collision → STOP, never overwrite. This POST can persist a service and incur charges. Approval applies to this target only.

## Single owner-root WSL transaction
1. Verify root Ubuntu `OLDX-Ubuntu-24.04` and A2W marker/receipt absent; verify prior **A2U** and **A2V** consumed root-only 0600 markers. Do not repeat prior A2U four GETs nor A2V `validateOnly`.
2. Hash-pin A2W runner, 8 new offline focused tests, and *unchanged* A2V body module by exact Git blob SHA. Run **only 8 new A2W tests**; on any syntax/test failure STOP pre-marker, no Cloud write.
3. Freeze exact A2V body SHA and resource identity. Atomically create A2W one-shot marker `/root/.oldx-step05-a2w-first-private-off-mediator-create-once-20261203` **BEFORE** token or POST. Never remove/reset it, including on 409, 403, timeout, network unknown, or partial success. No automatic retries or follow-up write.
4. One explicitly owner-pinned existing native WSL Google SDK access token, one create-only POST. It responds with a Cloud Run long-running Operation name. On success, save only safe operation name/status in `/root/.oldx-step05-a2w-first-private-off-mediator-operation-20261203.json` root-owned 0600, and print the Operation name. Do not persist tokens, HTTP error body or raw JSON.
5. **Operation accepted ≠ service READY.** Creation may be pending/fail asynchronously. On any result, stop; the next **new, separately scoped read-only** step can use the exact saved operation ID and one exact-service GET to confirm Ready, private config, immutable image and OFF env. No repeated POST, broad Cloud Run inventory, automatic polling loops, service delete, rollbacks, public ingress, IAM grants or enabled test.

### Limits and preserved no-repeat boundaries
- Current A2V validated-only operation was **ACCEPTED_OPERATION_NOT_POLLED**, final outcome UNKNOWN; no operation ID saved. Do not equate that with final validation success.
- A2R 5 IAM permission projections returned with limits; not proof of hierarchical deny/PAB nor Invoker. A2U all 4 service-name GETs 404 NOT_FOUND_OR_NOT_VISIBLE, not absolute absence; create-only 409 protects existing name.
- Prior A2J build and publication, A2K/A2L scan, A2N/A2O/A2P OCI/attachments, A2R, A2U, A2V and VPC/service-agent checks **NO REPEAT**.
- Production G2/G4/G8/security/provenance/hosted HOLD. Four-role enabled Product would still require nine numeric-version secret mounts, independently governed controller, exact six Invoker edges, routing and bounded seller/buyer acceptance.
- No claim of hosted execution until owner explicitly runs the newly pinned command and shares its resulting state.

## Cloud Run official references
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations/get
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/get

**CURRENT STATUS:** `A2W_OWNER_APPROVED_ONE_STAGING_OFF_SERVICE_CREATE`, `A2W_SOURCE_PREPARED`, `A2W_EIGHT_NEW_TESTS_NOT_RUN`, `A2W_CLOUD_CREATE_NOT_RUN`, `PRODUCTION_OFF`.
