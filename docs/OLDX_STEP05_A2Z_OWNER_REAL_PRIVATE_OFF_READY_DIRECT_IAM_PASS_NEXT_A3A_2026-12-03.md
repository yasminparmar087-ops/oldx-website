# Bajuto Step 05 — A2Z owner ACTUAL private OFF Mediator control-plane READY + direct IAM PASS, next A3A bounded plan

**Date:** 2026-12-03 IST. Repo `yasminparmar087-ops/oldx-website`; branch `security-hardening-review`. Screenshot owner root WSL. This is **not** Production GO.

## Actual A2Z screenshot — new evidence
File: `step05-a2z-mediator-iam-ready-readonly.py`, SHA256 `1d7f07621d479ef6eab0cf027d9193b30b04e2b6e36a222751aef4d99351de3a`. Executed in owner root WSL; SHA256 verification succeeded. Screen output:
```text
step05-a2z-mediator-iam-ready-readonly.py: OK
A2Z_ONE_EXACT_SERVICE_GET=HTTP_200
A2Z_PRIVATE_OFF_IMAGE_NETWORK_IDENTITY=PASS
A2Z_INVOKER_IAM_DISABLED=OMITTED_DEFAULT_FALSE_BY_PROTOJSON
A2Z_RECONCILING=OMITTED_DEFAULT_FALSE
A2Z_TERMINAL_CONDITION=CONDITION_SUCCEEDED
A2Z_OBSERVED_GENERATION_EQUALS_GENERATION=TRUE
A2Z_LATEST_READY_EQUALS_LATEST_CREATED=TRUE
A2Z_REVISION_METADATA_READY=PASS_WITH_LIMITS
A2Z_ONE_EXACT_SERVICE_IAM_GET=HTTP_200
A2Z_DIRECT_IAM_BINDING_COUNT=0
A2Z_SERVICE_DIRECT_PUBLIC_MEMBERS=NONE
A2Z_INHERITED_IAM_EFFECTIVE_AUTH_AND_HOSTED_HTTP=UNVERIFIED
A2Z_CLOUD_GETS=2 CLOUD_WRITES=0 IAM_WRITES=0 PRODUCT_OFF_PRODUCTION_OFF
A2Z_RESULT=PRIVATE_OFF_CONFIG_READY_DIRECT_IAM_PASS_WITH_LIMITS_NO_PRODUCTION_GO
```

## Interpretation (do not overstate)
- Mediator name: `projects/oldx-staging/locations/asia-south1/services/oldx-c2-mediator-h2ah`.
- Authenticated Cloud Run v2 get returned correct private ingress `INGRESS_TRAFFIC_INTERNAL_ONLY`, original immutable A2J child digest `sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0`, runtime SA, dedicated VPC/subnet, `OLDX_H2AH_ENABLED=false`, min0/max1, concurrency1, no OFF secret mounts.
- Missing boolean fields `invokerIamDisabled` and `reconciling` are consistent with ProtoJSON's omitted default false. Explicit true would be rejected by A2Z's static guard. No cloud IAM write to rectify a false-positive is justified.
- `CONDITION_SUCCEEDED`, observed==current generation, latest ready==latest created, reconciled defaults support **Cloud Run control-plane READY PASS_WITH_LIMITS**. Existing A2V service creation request configured HTTP startup `/healthz`, but this A2Z script did not separately inspect the actual hosted probe configuration/response; do **not** claim an independently authenticated `GET /healthz` returned 200/JSON body or proven end-to-end route.
- Exact service-level direct IAM get shows no bindings, including no direct public invoker. **Does not audit inherited project/folder/org roles, conditional policies or PAB/deny, or demonstrate an authorized internal caller.** `getIamPolicy` by itself is not an effective-inherited-policy proof.
- Two new GETs only. **No new Cloud Run/IAM/Registry/Secrets/Scheduler/Firebase/Production write.**
- Prior A2W persistent CREATE one-shot consumed; A2X/A2Y and A2Z read-only completed. DO NOT rerun old create, operation, read-only steps; protect root-only local markers/receipts.
- Image risk unchanged: A2L each reported 18 HIGH findings, 12 distinct CVE IDs, 0 CRITICAL at scan time. Trusted builder provenance not established; no vulnerability waiver / production release.

## Historical hosted HTTP failure — no repeated attempt
Existing [H2AD9 owner record](OLDX_STEP05_H2AD9_ACTUAL_NOT_FOUND_H2AE_EXACT_TEMP_PROBE_CLEANUP_2026-11-28.md) showed Cloud Scheduler attempted a private Gateway `/healthz`, ended `NOT_FOUND`, with **zero exact Cloud Run request logs**. The job was paused, then H2AF cleanup was recorded. Recreating/running that job without a different proven routing/auth strategy would repeat a failed experiment. No automatic public ingress or IAM grant.

Official docs: https://docs.cloud.google.com/run/docs/configuring/healthchecks ; https://docs.cloud.google.com/run/docs/securing/ingress ; https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/getIamPolicy ; https://protobuf.dev/programming-guides/json/

## A3A fast continuation — proposal prepared, no Cloud execution
[Three-remaining private OFF services approval packet](../deployment/four-role/a3a-three-remaining-private-off-owner-decision-source-only.json) is frozen **non-executable** (`executionAllowed:false`, `cloudResourceCreateApproved:false`), sourced from immutable repo A2J manifest and role config, no source rework. The three roles are **Gateway `oldx-c2-gateway-h2ah`**, **Backend `oldx-c2-backend-h2ah`**, **Reader `oldx-c2-kms-reader-h2ah`** using exact current A2J child images and own existing service identities; dedicated private VPC/subnet, no secrets, public access or Product enablement, min0/max1, HTTP startup `/healthz`. This is a new possible bounded **staging OFF-only diagnostic** stage and may incur usage cost plus residual image risk. Actual creates **require a distinct informed owner approval**; existing Mediator one-service consent never extended to three more.
Suggested after approval: one pre-reviewed, hash-verified 3-role fail-closed batch plan; per-target collision/marker/operation receipt, STOP on first unknown/error and never repeat consumed target; no IAM writes; follow with one collected exact-read-only status report. No independent hosted client/request proof should be inferred from any service READY. The historical A2J `executionAllowed:false` manifest stays unchanged.

## Gates still OPEN (not green)
- Effective inherited IAM, scoped role-to-role Invoker edges (six), private DNS/egress and independent authenticated hosted HTTP
- 9 immutable secret versions, signed config/controller trust and enabled Product mode
- Independent OCI builder provenance and 18-HIGH image risk disposition
- Bounded seller→buyer hosted lifecycle, G2/G4/G8/Step05 exit and separate owner production release.

**Checkpoint:** `A2Z_ACTUAL_PASS_WITH_LIMITS` | `MEDIATOR_CONTROL_PLANE_READY` | `DIRECT_SERVICE_IAM_NO_PUBLIC_BINDINGS` | `A3A_THREE_PRIVATE_OFF_SOURCE_APPROVAL_PACKET_ONLY` | `STEP05_ACTIVE` | `PRODUCT_OFF_PRODUCTION_OFF`.
