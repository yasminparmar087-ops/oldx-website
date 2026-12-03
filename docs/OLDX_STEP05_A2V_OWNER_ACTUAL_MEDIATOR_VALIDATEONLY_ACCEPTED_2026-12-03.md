# Bajuto Step05 A2V — owner actual first Mediator validateOnly Operation ACCEPTED (completion UNKNOWN)

**Date:** 3 December 2026 IST | **Project:** `oldx-staging` | **Region:** `asia-south1` | **Branch:** `security-hardening-review` | **Product/Production:** OFF

## Owner screenshot evidence (actual, NOT simulation)
Owner root WSL screenshot following the immutable, hash-checked A2V launcher at Git commit `93f15c2fdbf7089b6c43e0efb33644f9860997ec` showed these terminal result lines:

```text
A2V_HASHES_AND_SYNTAX=PASS
Ran 8 tests in 0.034s
OK
A2V_8_FOCUSED_TESTS=PASS
A2V_SINGLE_MEDIATOR_PRIVATE_OFF_BODY=LOCAL_PASS
A2V_BODY_SHA256=cf6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98
A2V_VALIDATEONLY_ONE_SHOT_MARKER=CONSUMED
A2V_VALIDATEONLY_OPERATION=ACCEPTED_OPERATION_NOT_POLLED
A2V_REQUESTS=1 SERVICE_CREATED=NO IAM_CHANGED=NO
A2V_NO_HOSTED_HEALTH_PROOF_NO_VULNERABILITY_OR_PROVENANCE_WAIVER
A2V_PRODUCTION_OFF_PRODUCT_OFF
A2V_COMMAND_EXIT_SUCCESS
PRODUCTION=OFF
```

**Interpretation is deliberately narrow.** The fixed A2V code issues one `POST` to Cloud Run Admin REST v2 `projects.locations.services.create` with `serviceId=oldx-c2-mediator-h2ah&validateOnly=true`; it received HTTP success with a syntactically acceptable Operation name and no *immediate* error. Its `ACCEPTED_OPERATION_NOT_POLLED` branch means the response did **not** contain `done:true` and did not include a final result. The script returns success for API **acceptance**, not final validation completion or service readiness. It does not log/save the server-assigned operation ID, and it deliberately does not poll. So **final validation operation outcome UNKNOWN**; do not invent a PASS or operation ID, nor repeat the consumed A2V request just to acquire one. The one-shot marker `/root/.oldx-step05-a2v-mediator-validateonly-once-20261203` is **CONSUMED: NO REPEAT/RESET**.

The official Cloud Run v2 method documents `validateOnly=true` as validation/defaulting **without persisting or creating resources**, and returns a long-running `Operation`. The `projects.locations.operations.get` method needs the exact returned operation name; this version of the A2V script did not preserve it. Thus the request was designed not to create a service. The screenshot is not independent Cloud Run project inventory, no hosted health probe was run, and no IAM policy or Secret Manager mutation was made.

Official evidence: 
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations/get
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations

## A2V verified scope (frozen)
- Target: **Mediator only**, service candidate `oldx-c2-mediator-h2ah`, existing SA `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com`.
- Exact A2J immutable Linux/amd64 child image `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-mediator-h2ah@sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0`; retain previously verified image/source association and do not rebuild/re-push.
- `INGRESS_TRAFFIC_INTERNAL_ONLY`, invoker IAM checking enabled, no public principal binding, Direct VPC all-traffic existing dedicated subnet; min0/max1, concurrency1, fixed Node entry, `OLDX_H2AH_ENABLED=false`, no Secret Manager mounts (ONLY suitable for OFF startup), internal `/healthz` intended as later distinct check.
- A2V source blob `36d5443599eacd2d75f60074c88b431168f2107d`, eight focused-test blob `d685891c5f0568355a641aa4c2346d4d664e5442`; 8/8 tests actual owner PASS. One request was sent and accepted; NO actual create-only invocation.
- Former A2U (7+11 tests/four service-name GETs) was also consumed, responses four `NOT_FOUND_OR_NOT_VISIBLE` (404, NOT absolute absence). A2R, A2N/A2O/A2P and earlier consumed markers remain frozen.

## Next gate — NOT yet deployed, NOT automatically approved
Create a source-only **first-Mediator create-only** readiness packet. If a future actual write is separately approved:
1. Get bounded owner approval for **one** staging-only, DEFAULT-OFF, private Mediator service creation and its cost/security risk. Images have A2L 18 HIGH scanner matches per role (12 distinct CVE IDs), and current independently witnessed build provenance is UNVERIFIED; do not declare CVEs fixed or production risk waived. A staging OFF-only containment exception, if chosen, must be explicitly recorded and restricted to this single non-public resource.
2. Use **exact Cloud Run v2 Service body** shown above; no `validateOnly` for actual create, but the call MUST be **create-only** `POST` with explicit `serviceId`. Never `PATCH`, `replace`, `allowMissing`, upsert, or update an existing service. If a resource already exists or permissions insufficient, STOP on collision (e.g. 409) and do not mutate it.
3. Before one actual create, do **new distinct purpose-scoped prewrite** protections for project/identity/body/target; avoid broad service discovery and **do not repeat A2U four GETs** or A2V validation. Any explicit marker must be consumed before the persistent write, and never reset on partial result.
4. After create (if independently approved and successful), read back exactly that new resource, confirm private ingress, SA, immutable image, OFF env, VPC, scaling and traffic. Do not use public ingress or assume the owner's outside-WSL laptop can call internal `run.app`. Only separately approved authenticated in-network health can observe 200 OFF/non-health 503.
5. Keep G2/G4/G8/security/provenance, 9 numeric secret mounts/controller custody, six Invoker edges, private routing and enabled seller/buyer tests HOLD. No production approval from OFF smoke alone.

**Status:** `A2V_OWNER_TESTS_8_OF_8_PASS`; `A2V_VALIDATEONLY_REQUEST_ACCEPTED_FINAL_OPERATION_UNKNOWN`; `A2V_MARKER_CONSUMED_NO_REPEAT`; `A2W_FIRST_CREATE_ONLY_SOURCE_PREP_NEXT`; `CLOUD_RUN_HOSTED_NOT_DEPLOYED`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`.
