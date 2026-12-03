# Bajuto Step05 A3C owner actual: all THREE Operations DONE; PORT-only false-positive candidate; A3D scoped GET-only follow-up

**3 December 2026, IST** | repo `yasminparmar087-ops/oldx-website` | branch `security-hardening-review`.

## Ground truth — latest owner screenshot, no A3C repeat
Owner ran SHA-verified existing Desktop A3C runner `step05-a3c-three-off-operation-config-iam-readonly-once.py`, SHA256 `f04d1dd00efd58f76f93a1ec6df39ed29f4ff0c26e98c5025833a1d39dd31c1d`. A3C correctly loaded the pinned executed A3B file and all 3 root-only A3B operation receipts, then consumed A3C one-shot marker.

| Role / service | Exact previously accepted create operation | Owner actual A3C |
|---|---|---|
| Gateway / `oldx-c2-gateway-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/59fa0939-e882-4250-a9f1-c2809ccee4fb` | `OPERATION_GET=HTTP_200`, `OPERATION=DONE_NO_REPORTED_ERROR`, `SERVICE_GET=HTTP_200`, `PRIVATE_OFF_CONFIG_REVISION=HOLD`, `MISMATCH_FIELDS=PORT` |
| Backend / `oldx-c2-backend-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/14816a7d-ab2a-484c-8cfc-ff5a0dccfe8e` | `OPERATION_GET=HTTP_200`, `OPERATION=DONE_NO_REPORTED_ERROR`, `SERVICE_GET=HTTP_200`, `PRIVATE_OFF_CONFIG_REVISION=HOLD`, `MISMATCH_FIELDS=PORT` |
| Reader / `oldx-c2-kms-reader-h2ah` | `projects/oldx-staging/locations/asia-south1/operations/a6dfe94c-c0c2-4129-8fa7-8d9543d4b58f` | `OPERATION_GET=HTTP_200`, `OPERATION=DONE_NO_REPORTED_ERROR`, `SERVICE_GET=HTTP_200`, `PRIVATE_OFF_CONFIG_REVISION=HOLD`, `MISMATCH_FIELDS=PORT` |

Concluding owner output `A3C_ROOT_ONLY_SUMMARY_SAVED=YES`; `A3C_CLOUD_GET_COUNT=6 MAX_9_CLOUD_WRITES=0 IAM_WRITES=0`; `A3C_AUTHENTICATED_HOSTED_HTTP_INHERITED_IAM_PROVENANCE=NOT_VERIFIED`; `A3C_PRODUCT=OFF PRODUCTION=OFF`; `A3C_RESULT=PARTIAL_OR_SECURITY_HOLD_NO_RETRY`. **All three CREATE operations completed without a reported error, but A3C did not reach service direct IAM GET or produce its aggregate PASS.** A3C marker consumed and root-only summary saved; NEVER rerun or reset it. A3B's three CREATEs likewise consumed, no retry or redeploy.

## Actual root cause of the A3C *reporting condition* (not yet actual Cloud JSON root cause)
Reviewed the exact A3C Python source at SHA256 above, frozen A3B source SHA256 `f0ab2e2c17c6acfda167b5fef0aafc70e814082b171b4cc7d4bfd10e9105974a`, actual submitted A3B body, A3A GitHub proposal and the latest handoff. A3C's `service_state` checks `c.get('ports') == [{'containerPort':8080}]`. This **requires full JSON-object equality**, so a documented valid `ContainerPort` JSON object containing `{'containerPort':8080,'name':'http1'}` would be rejected even though the intended port and HTTP/1 protocol are correct. All three A3C service-state `errors` contain **only** `PORT`; all other A3C checks, including its revision metadata readiness conditions, passed at that timestamp. **HYPOTHESIS ONLY:** Cloud Run adds `name:'http1'` on the GET; the raw port JSON was not saved/printed, so actual PORT shape remains **UNPROVEN** and cannot be promoted to PASS without a new exact read-only observation. Alternative missing/wrong port remains a real HOLD.

Google official REST docs describe `ContainerPort` as `{name:string, containerPort:integer}` with name `http1` or `h2c`, only one port. Config docs say service port default is 8080, but **an omitted port is NOT silently passed** by the proposed A3D. References:
- https://docs.cloud.google.com/run/docs/reference/rest/v2/Container
- https://docs.cloud.google.com/run/docs/configuring/services/containers

## Fast A3D candidate — source created and local tests passed, no owner Cloud call yet
Local conversation artifact `step05-a3d-port-normalization-direct-iam-readonly-once.py` SHA256 `3129f7a2046b2544a5a2bb5c21c860dfba54977d4d3cf07b21c5af9c3bc99c9f`, 9,545 bytes; tests `test_step05_a3d_port_normalization_new.py` SHA256 `0caf68fa1382a22a561f8c74126562811bf7ad1c5880bd9edfb43f4d9ff81a99`. `py_compile` PASS, **14/14 NEW local isolated focused cases PASS**; owner Cloud execution **NOT RUN**. The exact downloadable A3D file is supplied in this chat, its SHA and command pinned here; **the source file is not yet committed to GitHub**. No A3C or A3B tests rerun.

A3D's new one-shot root-only marker `/root/.oldx-step05-a3d-three-service-port-iam-readonly-once-20261203` is consumed before auth/Cloud GET, receipt `/root/.oldx-step05-a3d-three-service-port-iam-readonly-result-20261203.json` root-only 0600. Strict preflight verifies original pinned A3B and A3C Desktop files, exact A3B role markers/receipts, **A3C consumed marker and root-only prior summary with exact `configIssues==['PORT']` for all 3** and previous 3 operation DONE. No old Operation GET or A3C restart.

**Max 6 new exact Cloud Run v2 GETs only**: one GET of each of the three named services (rechecks every old A3C immutable digest / SA / ingress / OFF env / dedicated VPC / scaling / CPU/memory / startupProbe / revision readiness; refuses any drift other than prior `PORT`) and, for each role only if explicit `ports=[{containerPort:8080}]` or `[{containerPort:8080,name:'http1'}]`, one exact service-direct `:getIamPolicy?options.requestedPolicyVersion=3` GET rejecting direct `allUsers` or `allAuthenticatedUsers`. Absent port, changed port, multiple ports, additional unknown fields, `h2c`, unexpected type, drift, IAM 403 or public principal -> HOLD/STOP and no automatic retry. Never infer effective or ancestor policy from direct service policy. No operations GET, IAM writes, resource mutations, hosted HTTP, Secrets, Docker, Firebase, KMS or retries.

### Single owner root OLDX Ubuntu WSL command, after saving A3D beside the original A3B and A3C files
```bash
printf '%s\n' '3129f7a2046b2544a5a2bb5c21c860dfba54977d4d3cf07b21c5af9c3bc99c9f  step05-a3d-port-normalization-direct-iam-readonly-once.py' | sha256sum -c - && python3 -B step05-a3d-port-normalization-direct-iam-readonly-once.py --a3d-one-three-service-port-and-direct-iam-readonly
```
If `A3D_RESULT=THREE_PRIVATE_OFF_CONTROL_PLANE_READY_DIRECT_IAM_PASS_WITH_LIMITS`, it closes only this **three-service control-plane/direct service IAM** check, not authenticated hosted HTTP/private routing/effective inherited IAM or security release. If `A3D_STOP` or `PORT_OR_POLICY_HOLD_NO_RETRY`, **never rerun** A3D; preserve root-only receipts, screenshot the output for narrower exact next path.

## All other current HOLDs unchanged
A2Z already proved Mediator control-plane metadata readiness/direct service IAM no-public with limits; do not repeat. Older H2AD9 Scheduler private Gateway health returned NOT_FOUND, do not recreate or run it. Current A2J four-image A2L Grype report: 18 HIGH matches each (12 distinct CVE IDs), zero CRITICAL at scan time; independent builder attestation missing/unverified. Inherited/effective IAM, six role Invoker edges, nine enabled-only secret versions, signed runtime/controller trust, authenticated hosted private HTTP, bounded seller→buyer integration, Step05 G2/G4/G8 and production GO all HOLD. **Product OFF / Production OFF**.
