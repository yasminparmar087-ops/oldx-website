# Bajuto / OLDX Step05 A3D — owner actual THREE PRIVATE OFF Cloud Run control-plane READY and direct IAM PASS_WITH_LIMITS

**Date:** 2026-12-03 IST | **Source:** owner root Ubuntu WSL screenshot | **Branch:** `security-hardening-review` | **Project:** `oldx-staging` | **Region:** `asia-south1`.

## Actual owner screenshot; confirmed outputs
Owner executed previously pinned file `step05-a3d-port-normalization-direct-iam-readonly-once.py` with SHA-256 `3129f7a2046b2544a5a2bb5c21c860dfba54977d4d3cf07b21c5af9c3bc99c9f`. Shell: `step05-a3d-port-normalization-direct-iam-readonly-once.py: OK`, `A3D_PINNED_A3B_A3C_AND_PORT_ONLY_PRIOR_RECEIPT=PASS`, `A3D_ONE_SHOT_READONLY_MARKER=CONSUMED`.

| Role | Exact service | Actual new service GET | Port validation | Actual direct service IAM GET | Direct public members |
| --- | --- | --- | --- | --- | --- |
| Gateway | `oldx-c2-gateway-h2ah` | HTTP 200 | `EXPLICIT_8080_HTTP1_PASS` | HTTP 200 | NONE |
| Backend | `oldx-c2-backend-h2ah` | HTTP 200 | `EXPLICIT_8080_HTTP1_PASS` | HTTP 200 | NONE |
| Reader | `oldx-c2-kms-reader-h2ah` | HTTP 200 | `EXPLICIT_8080_HTTP1_PASS` | HTTP 200 | NONE |

Other exact output: `A3D_ROOT_ONLY_SUMMARY_SAVED=YES`; `A3D_CLOUD_GETS=6 MAX_6 IAM_WRITES=0 CLOUD_WRITES=0`; `A3D_AUTHENTICATED_HOSTED_HTTP_INHERITED_IAM_PROVENANCE=UNVERIFIED`; `A3D_PRODUCT=OFF PRODUCTION=OFF`; `A3D_RESULT=THREE_PRIVATE_OFF_CONTROL_PLANE_READY_DIRECT_IAM_PASS_WITH_LIMITS`.

This resolves A3C's `PORT`-only strict JSON equality HOLD: Cloud Run returned the explicit valid HTTP/1 port object with `name:'http1'` and `containerPort:8080`. Existing A3C already had three `DONE_NO_REPORTED_ERROR` operations and service HTTP200 reads with no other config drift, including revision readiness checks; A3D validated each full private OFF/immutable-image/current-SA/VPC/revision control-plane contract anew with port acceptance and direct no-public-members service IAM. **No re-deploy or IAM mutation was needed.**

In combination with [previous A2Z owner Mediator evidence](OLDX_STEP05_A2Z_OWNER_REAL_PRIVATE_OFF_READY_DIRECT_IAM_PASS_NEXT_A3A_2026-12-03.md), FOUR current A2J role service configurations (Mediator, Gateway, Backend, Reader) now have **control-plane READY and no direct service-public IAM grants PASS_WITH_LIMITS**. This **does not establish** any *effective inherited* IAM, private origin/path, authenticated hosted `GET /healthz` response, multi-role communication, trusted builder signature/provenance, CVE release waiver, enabled secrets/controller configuration, or Product seller/buyer workflow.

## Preserved one-shot operation boundaries
- A2W Mediator persistent create: CONSUMED, never repeat.
- A3B Gateway/Backend/Reader persistent create: three per-role markers CONSUMED, never repeat.
- A3C three Operations GET + Service GET, root-only summary: CONSUMED/recorded.
- A3D six GETs and root-only summary: CONSUMED/recorded; never rerun or clear marker.
- Do not redo A2X/A2Y/A2Z, A2J image build/push, A2L Grype/Syft, A2N/A2O/A2P registry metadata/attachments, A2R/A2U/A2V, H2AD9 old Scheduler failure or previous VPC/Service Agent work.
- No Cloud writes/IAM grants/secret mounts from this A3D stage. Other production/service changes require a new scoped owner approval.

## Fastest safe next gated work (proposal only, NOT approved as an active test)
Historical H2AD9 attempted a *different older Gateway* private hosted health request through Cloud Scheduler, yielding `NOT_FOUND` and 0 exact Cloud Run logs. Never repeat the old job or claim private HTTP proof. The next proof should focus on **one new independently authenticated, private OFF-only `/healthz` request to the current A2J Mediator** from a verified internal origin, without any Product write. Source-only assess existing internal caller suitability, Google Cloud Run ingress/Direct VPC requirements, exact URL/audience, minimum caller invoker policy and role identity, transient costs and cleanup. If no existing safe origin is available, a scoped one-shot Cloud Run Job probe with Direct VPC egress, no public access, max one task/attempt and a least-privilege exact target Invoker grant could be proposed for **distinct owner approval**. No job/image/build/deploy/IAM write or probe execution is currently authorized by prior three-service creation approval. Avoid public ingress and the old Cloud Scheduler job altogether. Do not infer that control-plane readiness proves runtime HTTP 200.

In parallel, source-only reconcile inherited IAM, six Invoker edges, 9 enabled secret versions, trusted OCI builder attestation and the current A2L 18 HIGH matches per image / 12 distinct CVE IDs / 0 reported Critical (as-of scan). G2/G4/G8/security and final production remain HOLD. **Step05 ACTIVE, Product OFF, Production OFF.**
