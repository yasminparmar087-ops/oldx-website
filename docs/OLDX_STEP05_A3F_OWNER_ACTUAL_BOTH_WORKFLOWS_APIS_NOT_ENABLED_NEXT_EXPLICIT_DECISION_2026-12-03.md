# Bajuto Step05 A3F — owner actual enabled-services inventory: both Workflows APIs NOT listed as ENABLED; no mutation

**Date:** 2026-12-03 ~19:37 IST | repo `yasminparmar087-ops/oldx-website` branch `security-hardening-review`, project `oldx-staging`, region `asia-south1`.

## Latest owner evidence (root Ubuntu WSL screenshot)
After correctly stopped one-shot A3E (do not rerun), owner ran the *new/different* native SDK read-only `gcloud --quiet --project=oldx-staging --account=yasminparmar087@gmail.com services list --enabled --format='value(config.name)'` and printed only exact matching services. Visible outputs:
```text
A3F_workflows.googleapis.com=NOT_LISTED_AS_ENABLED
A3F_workflowexecutions.googleapis.com=NOT_LISTED_AS_ENABLED
A3F_READONLY_NO_CLOUD_WRITE_PRODUCT_OFF_PRODUCTION_OFF
```
SDK command returned successfully, enabled-list output was nonempty, and *neither exact service name was on the enabled-services list*. This supplies meaningful corroboration that the Workflows API (and its separate Workflow Executions API) is not enabled in this project. It is not a direct per-service state `DISABLED` readout; describe precisely **NOT_LISTED_AS_ENABLED**. It explains the earlier A3E `API_DISABLED_OR_UNKNOWN_WORKFLOWS_GOOGLEAPIS_COM` safety STOP without alleging a Cloud deployment failure.

## External official verification
Google Cloud Workflows tutorial explicitly shows both services required to use Workflow execution API:
https://docs.cloud.google.com/workflows/docs/tutorials/execute-workflows-from-workflow (`gcloud services enable workflowexecutions.googleapis.com workflows.googleapis.com`).
Official Workflows pricing: https://cloud.google.com/workflows/pricing — billed usage is tied to executed workflow steps, with free monthly usage allowance; do not promise zero billing for the total Cloud Run workflow test.
Enabling Google Cloud APIs requires permission `serviceusage.services.enable`; not assumed from the previous A3F list result.

## Correct next decision and NO-REPEAT boundary
**Owner has not authorized API enabling**: prior A3E approval expressly excluded automatically enabling new APIs. Thus **no `gcloud services enable` command executed or authorized yet**. To proceed with the approved *one* temporary Workflow→new A2J Gateway internal/OIDC `GET /healthz`, request explicit consent to enable **only** the two exact services `workflows.googleapis.com` and `workflowexecutions.googleapis.com` in **staging `oldx-staging`**. No unrelated API, no production, IAM broadening or Product enable.

After distinct approval, use a separate hash-pinned one-shot authorized Service Usage enable packet/check, with a consumed root marker before service changes, preserve possible partial results and do not blindly retry on a timeout; then read only newly needed facts. **Do not reset/rerun A3E consumed marker** or repeat A3F's completed enabled-services list. A3E earlier preflight stopped before Gateway actual root URL, temporary workflow exact-name occupancy, direct IAM ETag and workflows executions state; prepare *remainder-only* continuation after API enable, then narrowly guarded Workflows create/one OIDC execution/cleanup under original owner approval. It is not an endorsement to run anything today without API approval.

Existing four A2J Cloud Run role services are private/OFF control-plane READY with no direct public bindings PASS_WITH_LIMITS from A2Z/A3D. Actual authenticated hosted HTTP, inherited/effective IAM, six role-to-role invoker edges, nine enable-only secret versions/controller custody, independent builder provenance, image 18 HIGH/12 CVE signatures, G2/G4/G8/Step05 release and Production remain HOLD. Preserve A2J/A2L/A2N/O/P/A2R/U/V/A2W/A2X/Y/Z/A3B/C/D and H2AD9 no-repeat markers.

**Checkpoint:** `A3F_BOTH_APIS_NOT_LISTED_ENABLED`, `A3E_API_PREFLIGHT_MARKER_CONSUMED`, `NO_CLOUD_WRITE`, `STEP05_ACTIVE`, `PRODUCT_OFF_PRODUCTION_OFF`.
