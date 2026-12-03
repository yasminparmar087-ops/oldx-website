# Bajuto Step05 A2V — first Mediator Cloud Run v2 validateOnly (NO PERSISTENT DEPLOY)

**Date:** 3 December 2026 IST | **Branch:** `security-hardening-review` | **Execution:** new owner-scoped A2V proposal prepared, **not yet run** | **Production OFF**

## Real predecessor: A2U owner completed successfully, do not repeat
The owner screenshot confirms **7/7 fixed A2U offline tests**, **11/11 new A2T offline tests**, six source Git blobs and nondeployable four-role OFF proposal PASS. Then `A2U_PREWRITE_ONE_SHOT_MARKER=CONSUMED`; exactly **four** Cloud Run v2 GETs for the proposed Mediator/Gateway/Backend/Reader service names all returned `NOT_FOUND_OR_NOT_VISIBLE`; `A2U_READONLY_SERVICE_NAME_GETS=4`, `A2U_RESULT=READONLY_PREWRITE_COMPLETE_WITH_LIMITS`, `A2U_CORRECTED_COMMAND_EXIT_SUCCESS`, Production OFF. This is **404 NOT_FOUND_OR_NOT_VISIBLE**, NOT proof of absolute absence or permission to upsert. [Canonical actual A2U receipt](OLDX_STEP05_A2U_OWNER_ACTUAL_7_11_FOUR_NAMES_READONLY_PASS_2026-12-03.md), committed `9488bdaa19cab553c8d1ac172d3456ba2109da48`. **A2U marker consumed: no repeat/reset**. All previous A2R/A2P/A2O/A2N/A2L/A2J and VPC/service-agent prior probes consumed/frozen.

## First distinct new operation — one validation-only request, not a hosted deployment
Official Cloud Run REST v2 `projects.locations.services.create` supports `validateOnly=true`, which validates/defaults the request **without persisting resources**: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create .

Only if owner explicitly invokes approved script: **ONE** `POST` (no retry, no automatic operation polling) to:

```text
https://run.googleapis.com/v2/projects/oldx-staging/locations/asia-south1/services?serviceId=oldx-c2-mediator-h2ah&validateOnly=true
```

Proposed v2 Service body is **not** `deployment/four-role/manifest.json` (which remains `executionAllowed:false`, full of uncreated/unknown Secret Manager volume references and v1 Knative annotations). The new exact v2 Mediator-only body uses:
- **Immutable Mediator A2J Linux/amd64 child** `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-mediator-h2ah@sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0`
- Existing exact Mediator runtime SA `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com`
- `ingress=INGRESS_TRAFFIC_INTERNAL_ONLY`, `invokerIamDisabled=false`, no public IAM grants. Existing Direct VPC egress `ALL_TRAFFIC`, VPC `oldx-c2-staging-private-vpc`, subnet `oldx-c2-staging-asia-south1`.
- `scaling={minInstanceCount:0,maxInstanceCount:1}`, concurrency 1, timeout `15s`, CPU 1, memory 512Mi; fixed container node entry point and mediator file, port 8080; exact `OLDX_H2AH_ENABLED=false`, startup probe `/healthz`. No Secret Manager mounts, no volume references, no `latest` image.
- Validation-only is **not** remote image startup, not an authenticated network/private-route test, not a provenance attestation and not a security CVE waiver.

**New reviewed source**, at [`scripts/step05-a2v-mediator-validateonly-once.py`](../scripts/step05-a2v-mediator-validateonly-once.py), Git blob `36d5443599eacd2d75f60074c88b431168f2107d`, 10,037 bytes. `--owner-approve-a2v-mediator-validateonly-once` is required, otherwise DEFAULT OFF. Preflight requires exact WSL root and trusted consumed A2U marker. Source pins existing native gcloud SDK/config and owner/project; zero new IAM/auth logins. Strict exact URL+body structural allowlist, no redirects, bounded response, no secrets/errors/tokens printed. A **distinct** `/root/.oldx-step05-a2v-mediator-validateonly-once-20261203` root-owned 0600 marker is atomically consumed BEFORE auth/API. If *anything* fails after marker, STOP and **do not retry or delete marker**. A successful accepted Operation from validateOnly means only validation accepted/pending, not that any Cloud Run service or revision exists; no poll here.

[Eight NEW mock-only focused tests](../scripts/step05-a2v-mediator-validateonly-once.test.py), Git blob `d685891c5f0568355a641aa4c2346d4d664e5442`, 5,291 bytes, test default OFF, exact immutable Mediator, payload fields, rejection of public/true/secret/mutable image/wrong SA, exact POST URL, HTTP 409 fail-closed, and marker before auth. **Tests are SOURCE READY, not yet run in owner WSL**, so do not say 8/8 PASS yet. Static GitHub readback confirms all eight `unittest.TestCase` methods include `self`. Old 7+11 tests already owner PASS **must not be rerun**.

## Step boundaries
After *one* successful A2V owner validation, record its exact limited result; independently approve real **create-only** first Mediator private DEFAULT-OFF deployment only with bounded cost/risk and first-resource protection. Cloud Run v2 create without `validateOnly` would **persist a new service and could incur charges**, thus it is a **separate write approval**; do not infer consent from this validateOnly proposal. No `patch`, `allowMissing`, upsert, IAM grant, VPC creation, secret import, public ingress, KMS sign or production. Do not assume owner laptop can call internal `/healthz`; a genuinely internal authenticated route is needed later.

Residual risks after any successful validation: **18 HIGH vulnerabilities per image, 0 Critical reported, 12 distinct CVE IDs**, independent current-image builder provenance **unverified**, 9 secrets/numeric versions and independent controller trust missing for enabled mode, six Invoker edges and actual internal DNS/egress unverified, G2/G4/G8 security/hosted/production GO HOLD. Product remains OFF.

**Status:** `A2U_OWNER_PASS_WITH_LIMITS_CONSUMED`, `A2V_SOURCE_READY_NOT_EXECUTED`, `A2V_8_NEW_TESTS_NOT_EXECUTED`, `CLOUD_RUN_HOSTED_NOT_DEPLOYED`, `STEP05_ACTIVE`, `PRODUCTION_OFF`.
