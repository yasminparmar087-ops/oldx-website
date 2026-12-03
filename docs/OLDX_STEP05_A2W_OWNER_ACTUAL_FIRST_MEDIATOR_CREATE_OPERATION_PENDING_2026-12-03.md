# Bajuto Step05 A2W — owner actual first private OFF Mediator create operation accepted (pending)

**Date:** 2026-12-03 IST | **Branch:** `security-hardening-review` | **Source:** owner's root WSL screenshot | **Production/Product:** OFF.

## New owner-run evidence (do not repeat)
The owner executed the corrected, pinned A2W command after the prior premarker SHA typo fix:
- `A2W_CORRECTED_HASHES_AND_SYNTAX=PASS`
- `Ran 2 tests in 0.008s / OK` and `A2W_2_CORRECTED_TESTS=PASS`; these are precisely previous A2W failures 03 and 06. Six other A2W tests previously passed and were **not rerun**.
- `A2W_FROZEN_MEDIATOR_PRIVATE_OFF_BODY_SHA256=f6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98` (64 hex).
- `A2W_ONE_CREATE_ONLY_POST_PREPARED_NO_UPSERT`
- `A2W_CREATE_ONE_SHOT_MARKER=CONSUMED`
- `A2W_OPERATION_NAME=projects/oldx-staging/locations/asia-south1/operations/9e6fe432-8c78-43ec-9ebe-96594a1cbea3`
- `A2W_OPERATION_STATUS=OPERATION_ACCEPTED_PENDING`
- `A2W_RECEIPT_SAVED_ROOT_ONLY=YES`
- `A2W_CREATE_POST_COUNT=1 IAM_WRITES=0`
- `A2W_NO_HOSTED_HEALTH_PROOF_NO_PRODUCTION_GO`
- `A2W_CORRECTED_COMMAND_EXIT_SUCCESS`; `PRODUCT=OFF PRODUCTION=OFF`.

The output shows exactly one create-only POST accepted as a Cloud Run long-running operation, **not** a completed or READY service. The root-only 0600 receipt path from the frozen runner is `/root/.oldx-step05-a2w-first-private-off-mediator-operation-20261203.json`; the consumed A2W one-shot marker path is `/root/.oldx-step05-a2w-first-private-off-mediator-create-once-20261203`. **Never delete/reset either, never repeat the create POST, even if a read fails.** Do not assert actual Cloud service health, condition, or final create success.

## Immediate next bounded read-only step (A2X)
One exact Cloud Run v2 operation GET only, using the operation name above and preexisting owner native WSL SDK credentials; no polling loop. If operation is done without `error`, one exact Cloud Run v2 GET of `projects/oldx-staging/locations/asia-south1/services/oldx-c2-mediator-h2ah` to inspect `terminalCondition`, `reconciling`, `latestReadyRevision`, `ingress`, `invokerIamDisabled`, `scaling`, `template.serviceAccount`, `template.vpcAccess`, `template.containers[0].image` and `OLDX_H2AH_ENABLED=false`. No health/traffic probe from laptop and no secret/IAM mutations. A2W acceptance, even with a service GET, is not external hosted /healthz success. If pending, stop without auto-loop; another separately initiated read-only lookup can be considered later.

**Pinned identity:** `oldx-staging`, `asia-south1`, `oldx-c2-mediator-h2ah`, immutable previously frozen A2J Mediator image; service MUST remain internal-only/default-OFF. Current 18 HIGH and provenance/9-secret/six-Invoker-edge enabled-release HOLD remains.

## Preserve history and approval boundaries
No A2J builds/push, A2L scan, A2N/A2O/A2P OCI/attachment, A2R permissions, A2U four name GET, A2V validation POST, or A2W create retry. Other three services not approved, no public ingress, no IAM grants, no enabled Product, no production. Step05 **ACTIVE**; G2/G4/G8, hosted, security, provenance **HOLD**.

Official Cloud Run API methods: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations/get and https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/get
