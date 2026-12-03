# Bajuto Step 05 A3G — Task 34 final owner approval: enable exactly two Workflows APIs on staging

**Date:** 2026-12-03 IST. **Repo:** `yasminparmar087-ops/oldx-website`, **branch:** `security-hardening-review`.
**Project:** `oldx-staging` only. **Region for later test:** `asia-south1`.

## Owner decision and verified checkpoint

In the immediately following chat, the owner stated `bajuto task 34 no abhyas karo, task 34 na chhella msg mate manjuri chhe` and thereby explicitly approved the **last Task 34 proposal only**: enable exactly `workflows.googleapis.com` and `workflowexecutions.googleapis.com` for `oldx-staging`. This supersedes the earlier A3F no-enable boundary for just these two APIs. It **does not** authorize any other API, Production or Product ON, public accessibility, broad IAM grants, new deployment, secret mount, build, repeat of A3E/A3F, or security waiver.

Latest actual A3F owner evidence was `A3F_workflows.googleapis.com=NOT_LISTED_AS_ENABLED`, `A3F_workflowexecutions.googleapis.com=NOT_LISTED_AS_ENABLED`, and `A3F_READONLY_NO_CLOUD_WRITE_PRODUCT_OFF_PRODUCTION_OFF`. Actual successful API enabling **has not yet been observed**, so retain `A3G_OWNER_APPROVED_NOT_EXECUTED` until an owner screenshot confirms otherwise. Existing A3E first-API preflight marker **CONSUMED**, no replay. Four A2J Cloud Run roles are private/OFF, control-plane READY and no direct public IAM bindings PASS_WITH_LIMITS from A2Z/A3D. Authenticated hosted HTTP is NOT YET verified.

## One owner root WSL command — one distinct operation, fail closed

Paste the **entire block once** in the previously working `OLDX-Ubuntu-24.04` root WSL shell. It explicitly selects the already-used Linux SDK, owner configuration, project and account. It writes a new root-only A3G marker **before any Cloud mutation**. It sends one `gcloud services enable` request specifying only the two approved services, with a timeout and no retries, then performs **one new post-change enabled-service check** (this is not the already completed A3F pre-change inventory). On timeout, errors, partial/unknown results, or existing marker: **STOP; never repeat or reset the marker**. Raw IAM/credentials are not printed.

```bash
(
  set -euo pipefail
  umask 077
  if [ "$(id -u)" != 0 ]; then echo A3G_STOP=REQUIRES_ROOT_WSL; exit 1; fi
  g=/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud
  export CLOUDSDK_CONFIG=/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config
  if [ ! -x "$g" ] || [ ! -d "$CLOUDSDK_CONFIG" ]; then
    echo A3G_STOP=NATIVE_SDK_OR_OWNER_CONFIG_MISSING; exit 1
  fi
  marker=/root/.oldx-step05-a3g-enable-exact-two-workflows-apis-once-20261203
  if ! ( set -C; printf '%s\n' 'A3G_ATTEMPT_CONSUMED; oldx-staging; exactly two Workflows APIs; no retry' > "$marker" ) 2>/dev/null; then
    echo A3G_STOP=ONE_SHOT_MARKER_ALREADY_EXISTS_NO_REPEAT; exit 1
  fi
  echo A3G_ONE_SHOT_MARKER=CONSUMED
  if timeout --signal=TERM --kill-after=10s 180s "$g" --quiet --project=oldx-staging --account=yasminparmar087@gmail.com services enable workflows.googleapis.com workflowexecutions.googleapis.com >/dev/null; then
    echo A3G_ENABLE_CLI=SUCCESS
  else
    echo A3G_STOP=ENABLE_FAILED_OR_TIMED_OUT_STATE_UNKNOWN_NO_RETRY
    exit 1
  fi
  if enabled="$(timeout --signal=TERM --kill-after=10s 90s "$g" --quiet --project=oldx-staging --account=yasminparmar087@gmail.com services list --enabled --format='value(config.name)')"; then
    test -n "$enabled" || { echo A3G_STOP=POSTCHECK_EMPTY_NO_RETRY; exit 1; }
  else
    echo A3G_STOP=POSTCHECK_UNKNOWN_NO_RETRY; exit 1
  fi
  for api in workflows.googleapis.com workflowexecutions.googleapis.com; do
    if printf '%s\n' "$enabled" | grep -Fqx "$api"; then
      printf 'A3G_%s=ENABLED\n' "$api"
    else
      printf 'A3G_%s=NOT_LISTED_AS_ENABLED\n' "$api"
      echo A3G_STOP=PARTIAL_OR_UNKNOWN_NO_RETRY
      exit 1
    fi
  done
  echo A3G_RESULT=BOTH_WORKFLOWS_APIS_ENABLED_VERIFIED
  echo A3G_PRODUCT_OFF_PRODUCTION_OFF_NO_IAM_NO_WORKFLOW_CREATE
)
```

Note: `gcloud services enable` may activate Google-managed service agents/dependencies as part of normal API enablement. API and later Workflows execution may have billable usage; this approval is not Production GO. CLI `--quiet` prevents interactive prompts. The marker is intentionally consumed even if the Google operation times out: a subsequent verification/reconciliation is a **new, read-only** step; do not blindly re-send enable.

## Follow-on Step 05 after a real A3G PASS

Only if the owner actually reports both exact `A3G_...=ENABLED` lines and `A3G_RESULT=BOTH_WORKFLOWS_APIS_ENABLED_VERIFIED`: design/run a **new remainder-only** Workflows preflight for the already approved one temporary same-project Workflows OIDC `GET /healthz` to NEW A2J Gateway `oldx-c2-gateway-h2ah` in `asia-south1`. Reuse frozen A3D actual READY evidence; do not rerun A3E (consumed) or A3F. Fetch only missing exact live Gateway root URL, temporary Workflow name availability, and target direct IAM ETag/policy; guard one narrowly scoped Mediator SA Invoker change, one temporary Workflow create, one execution and identity-safe cleanup. No public ingress, Product ON, six broad Invoker edges, extra APIs, Production, or retries of uncertain operations.

Still HOLD: effective inherited IAM, nine Product secret versions/controller custody, hosted service-to-service route, trusted image provenance, 18 HIGH scan matches per image / 12 distinct CVE IDs, G2/G4/G8, Step05 final exit and Production. Existing A2J/A2L/A2N/O/P/A2R/U/V/A2W/X/Y/Z/A3B/C/D/E/F and H2AD9 no-repeat evidence must be preserved.

**Status at authoring:** `A3G_OWNER_APPROVED_NOT_EXECUTED`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`.

Official docs: https://docs.cloud.google.com/workflows/docs/tutorials/execute-workflows-from-workflow and https://docs.cloud.google.com/sdk/gcloud/reference/services/enable .
