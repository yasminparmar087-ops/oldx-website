# Bajuto Step05 A3E — owner actual STOP on first Workflows API state, no Cloud writes; preserve marker and use distinct enabled-service inventory

**Date:** 2026-12-03 IST, owner root `OLDX-Ubuntu-24.04` WSL screenshot. Branch: `security-hardening-review`. Product/Production OFF.

## Actual A3E result, not a failed deployment
Owner executed SHA-pinned `step05-a3e-workflows-gateway-preflight-once.py` file SHA256 `f5e754393ea52ecfc4c62c9ab304053d3e69f6092681df3d70e3c62717323521`, after approved limited Workflows OIDC private Gateway `GET /healthz` proposal. Screenshot exactly:
```text
step05-a3e-workflows-gateway-preflight-once.py: OK
A3E_FROZEN_A3D_OWNER_READY_RECEIPT=PASS
A3E_READONLY_PREFLIGHT_ONE_SHOT_MARKER=CONSUMED
A3E_STOP=API_DISABLED_OR_UNKNOWN_WORKFLOWS_GOOGLEAPIS_COM
A3E_NO_RETRY_PRESERVE_ROOT_RECEIPTS
A3E_CLOUD_WRITES=0 PRODUCT_OFF PRODUCTION_OFF
```
**Stop occurred on first read-only Service Usage GET and before workflow-name, Gateway URI, Gateway IAM or Workflow Executions API GETs.** No Workflow created; no IAM grant/cleanup attempted, no hosted HTTP, no Service Usage API enabled. Do not rerun A3E or remove `/root/.oldx-step05-a3e-workflows-private-gateway-preflight-once-20261203`. The preflight root receipt for success is NOT claimed saved.

## Code review: why STOP label cannot prove DISABLED
Exact pinned A3E source (mounted local copy) `run` calls `get_resource('https://serviceusage.googleapis.com/v1/projects/38472235077/services/workflows.googleapis.com')`. On HTTP 200 JSON it calls:
```python
need(d.get('name')=='projects/'+PROJECT_NUM+'/services/'+name
     and d.get('state')=='ENABLED','API_DISABLED_OR_UNKNOWN_'+...)
```
A3E would print `EXACT_GET_HTTP_*_NO_AUTO_RETRY` on HTTP 403/404. Therefore screenshot supports at most that the first Service Usage GET returned a decodable object but **either the state was not `ENABLED`, or the resource `name` differed from the hard-coded expected form**. No response state/name was printed or stored by A3E. This is not proof of actual API disabled. Google Service Usage v1 docs confirm `name` is `projects/NUMBER/services/SERVICE` and `state` is `ENABLED` or `DISABLED` (and unspecified), but actual response still needs a distinct observation. See https://docs.cloud.google.com/service-usage/docs/reference/rest/v1/services and https://docs.cloud.google.com/service-usage/docs/reference/rest/v1/services/get .

## NEW narrow independent *read-only* diagnostic; not an A3E retry
Do not build a new Python runner or duplicate A3E's five-call preflight. Use the already successful **native Linux Google Cloud SDK** in owner's root WSL to run one **NEW Service Usage `services.list --enabled`** (different method/information from A3E's single `services.get`), with project/account/config explicit. Show only whether the exact `workflows.googleapis.com` and `workflowexecutions.googleapis.com` are listed in the enabled set, not all services, credentials or tokens. Shell fail-closed on any SDK/list/empty response; do not treat errors as DISABLED.

```bash
(
 set -euo pipefail
 g=/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud
 export CLOUDSDK_CONFIG=/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config
 test -x "$g" || { echo A3F_STOP=NATIVE_SDK_MISSING; exit 1; }
 if ! enabled=$("$g" --quiet --project=oldx-staging --account=yasminparmar087@gmail.com services list --enabled --format='value(config.name)'); then
   echo A3F_STOP=SERVICE_USAGE_LIST_UNAVAILABLE
   exit 1
 fi
 test -n "$enabled" || { echo A3F_STOP=EMPTY_ENABLED_LIST_UNTRUSTED; exit 1; }
 for api in workflows.googleapis.com workflowexecutions.googleapis.com; do
   if printf '%s\n' "$enabled" | grep -Fqx "$api"; then
     printf 'A3F_%s=ENABLED\n' "$api"
   else
     printf 'A3F_%s=NOT_LISTED_AS_ENABLED\n' "$api"
   fi
 done
 echo A3F_READONLY_NO_CLOUD_WRITE_PRODUCT_OFF_PRODUCTION_OFF
)
```
No API enable command, IAM mutation, Workflows execute, Workflow creation or cleanup. If both listed `ENABLED`, A3E source predicate might be a mismatch; design a **new distinct remainder-only** preflight based on the consumed marker. If `workflows.googleapis.com` not listed as enabled, then the earlier STOP was plausibly a legitimate disabled state; owner **did not approve** enabling APIs automatically and a new narrow explicit decision would be required before enabling **only** the missing necessary API(s). DO NOT enable `workflowexecutions.googleapis.com` just because A3E never reached its state check: assess both results first. If list errors, do not infer any state; choose UI API dashboard or separate explicit targeted investigation. Normal API enable itself does not imply Production GO.

## No-repeat and remaining HOLDs
Four current A2J Cloud Run services (Mediator, Gateway, Backend, Reader) control-plane private OFF READY + no direct public IAM binding PASS_WITH_LIMITS (Mediator A2Z, other three A3D). **Never redo** A3E consumed preflight, A3D/A3C/A3B, Mediator A2W/A2X/A2Y/A2Z, A2J builds/push, A2L scans, A2N/O/P evidence, A2R/U/V, old Scheduler H2AD9. Effective inherited IAM, private authenticated hosted HTTP, six invoker edges, enabled Product secrets/controller, trusted OCI source provenance, 18 HIGH per A2J image / 12 distinct CVE IDs, full seller→buyer integration, G2/G4/G8 Step05 exit, and Production all HOLD.

**Status:** `A3E_OWNER_ACTUAL_STOP_API_DISABLED_OR_UNKNOWN_WORKFLOWS_GOOGLEAPIS_COM`; `A3F_NEW_READONLY_ENABLED_API_LIST_NOT_OWNER_RUN`; `STEP05_ACTIVE`; `PRODUCT_OFF_PRODUCTION_OFF`.
