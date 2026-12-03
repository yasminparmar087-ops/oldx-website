# Bajuto Step05 A2U — owner actual 7+11 tests and four Cloud Run service-name GETs PASS_WITH_LIMITS

**Date:** 3 December 2026 IST | **Repo:** `yasminparmar087-ops/oldx-website` | **Branch:** `security-hardening-review` | **Production OFF**.

## Actual evidence observed in owner root WSL screenshot
The owner re-ran the corrected, immutable hash-checked A2U wrapper from Git commit `471f94b5950702558cbf2e075ff7c5fa0fca12a7`. It is no longer the earlier missing-`self` premarker test07 failure. The screenshot shows, in exact order:

```text
A2U_FIXED_HASHES_AND_SYNTAX=PASS
Ran 7 tests in 0.067s
OK
A2U_7_FOCUSED_TESTS=PASS
A2U_SIX_PINNED_GIT_BLOBS_AND_SYNTAX=PASS
A2U_11_NEW_A2T_OFFLINE_TESTS=PASS
A2U_FOUR_OFF_SOURCE_PROPOSALS=PASS_NOT_DEPLOYABLE
A2U_PREWRITE_ONE_SHOT_MARKER=CONSUMED
A2U_MEDIATOR_NAME=NOT_FOUND_OR_NOT_VISIBLE
A2U_GATEWAY_NAME=NOT_FOUND_OR_NOT_VISIBLE
A2U_BACKEND_NAME=NOT_FOUND_OR_NOT_VISIBLE
A2U_READER_NAME=NOT_FOUND_OR_NOT_VISIBLE
A2U_READONLY_SERVICE_NAME_GETS=4
A2U_404_DOES_NOT_PROVE_ABSENCE_CREATE_ONLY_POST_REQUIRED
A2U_NO_CLOUD_WRITES_NO_DEPLOY_NO_IAM_PRODUCTION_OFF
A2U_RESULT=READONLY_PREWRITE_COMPLETE_WITH_LIMITS
A2U_CORRECTED_COMMAND_EXIT_SUCCESS
PRODUCTION=OFF
```

The A2U one-shot marker `/root/.oldx-step05-a2u-four-off-prewrite-readonly-once-20261203` is **CONSUMED_SUCCESS**. All **7 corrected new A2U mock tests** and **11 new A2T offline tests** were genuinely executed and passed. This is owner terminal evidence, not independent access to the owner WSL or raw Google API responses.

## Exact limited conclusion
Exactly four Cloud Run v2 service GETs were made, for the four **proposed current A2J** candidate service IDs within `oldx-staging` / `asia-south1`:

| Role | Exact candidate service ID | API observation |
|---|---|---|
| Mediator | `oldx-c2-mediator-h2ah` | 404 `NOT_FOUND_OR_NOT_VISIBLE` |
| Gateway | `oldx-c2-gateway-h2ah` | 404 `NOT_FOUND_OR_NOT_VISIBLE` |
| Backend | `oldx-c2-backend-h2ah` | 404 `NOT_FOUND_OR_NOT_VISIBLE` |
| Reader | `oldx-c2-kms-reader-h2ah` | 404 `NOT_FOUND_OR_NOT_VISIBLE` |

**Never upgrade HTTP 404 to unqualified "service definitely absent"** because visibility and policy can affect resource discovery. **Create-only** service POST, not patch or upsert, is required for any separately authorized future staging operation; name collision/permission errors must stop without modifying an existing service. No Cloud Run service was created; no IAM binding or Secret Manager changes; `executionAllowed:false`, Product OFF and production OFF all remain.

## Frozen completed operations — DO NOT REPEAT
- A2J four immutable image builds/publishes; A2K/A2L scans, 18 HIGH matches / 0 Critical per role, 12 distinct HIGH CVE IDs; no blanket security waiver.
- A2N/A2O OCI; A2P four Artifact Registry Attachments GETs; A2R five effective permission *projections*; A2U four service-name GETs, **all one-shot markers consumed**.
- Previous VPC/subnet/PGA creation, service-agent IAM membership probes, earlier staging Cloud Run works; no broad sweeps or cleanup.

## Next distinct small step
Prepare the first **Mediator-only** source-verified Cloud Run v2 `services.create?serviceId=oldx-c2-mediator-h2ah&validateOnly=true` request, with EXACT current A2J child digest, existing runtime SA, private ingress `INGRESS_TRAFFIC_INTERNAL_ONLY`, existing Direct VPC egress `ALL_TRAFFIC`, min0/max1, concurrency1, `OLDX_H2AH_ENABLED=false`, no secret mounts, no `allUsers`, no Product activation, and no other service. The request MUST be **validateOnly**; Google documents that `validateOnly=true` checks and defaults configuration without persisting resources. A successful validation is **not a hosted startup**. Require separate owner-aware and risk-scoped approval before any eventual create-only actual service creation and costs. Do not call validation or deploy merely by writing this document. Official reference: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create

**Current result:** `A2U_OWNER_RUN_COMPLETE_PASS_WITH_LIMITS`, `A2U_MARKER=CONSUMED_DO_NOT_REPEAT`, `A2T_11_TESTS=OWNER_PASS`, `CLOUD_RUN_HOSTED=NOT_DEPLOYED`, `A2J_INDEPENDENT_BUILD_PROVENANCE=UNVERIFIED`, `G2_G4_G8_SECURITY=HOLD`, `STEP05=ACTIVE`, `PRODUCTION=OFF`.
