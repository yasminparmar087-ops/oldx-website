# Bajuto Step 05 — A3T actual HTML 404, cleanup PASS; next read-only evidence

**2026-12-03 ~22:03 IST | Branch:** security-hardening-review | Project: oldx-staging

## Owner actual local screenshot (zero Cloud operations)

    A3T_HTTP_ERROR=404_CONFIRMED
    A3T_ERROR_BODY_KIND=HTML
    A3T_RESPONSE_CONTENT_TYPE=HTML
    A3T_RESULT=LOCAL_CLASSIFICATION_COMPLETE
    A3T_CLOUD_CALLS=0
    A3T_FILE_WRITES=0

From the preceding second post-A3O hosted attempt, SHA-verified owner output was: POST_A3O_ONE_SHOT_MARKER=CONSUMED; POST_A3O_HEALTH=NOT_PASS; POST_A3O_EVIDENCE=SAVED; POST_A3O_OUTCOME_CLASS=HTTP_ERROR; POST_A3O_HTTP_STATUS=404; POST_A3O_IAM_CLEANUP=VERIFIED; POST_A3O_WORKFLOW_CLEANUP=VERIFIED; POST_A3O_FORWARD_STOP=NONE; POST_A3O_CLEANUP_STOP=NONE. No owner journal/token/IAM policy contents were shared. Do NOT replay this Workflow or reset marker.

## Static source facts and careful inference

- Source functions/staging-marketplace/four-role/server.mjs returns HTTP 200 JSON for GET exact /healthz even when bound() is false. gateway.mjs starts that server and the pinned Gateway Dockerfile uses it as CMD.
- The HTML HTTP404 from one Workflows OIDC GET is inconsistent with reaching this source handler **if** the deployed image and route match this source. It is a hint, NOT proof, of a platform/frontend error. Source digest provenance and live route identity are not fully proven.
- Official Cloud Run troubleshooting says 404 can result from wrong URL, application route, ingress rules, or disabled default run.app URL; the last two may have no revision request log: https://docs.cloud.google.com/run/docs/troubleshooting#http_404_not_found
- Official Google documentation expressly permits same-project Workflows to invoke internal-only Cloud Run at the default run.app URL: https://docs.cloud.google.com/run/docs/securing/ingress and https://docs.cloud.google.com/workflows/docs/calling-run-functions
- Do NOT change ingress to public, grant broader Invoker, retry the consumed test, or assume IAM propagation caused this 404. The earlier A3J authorization failure was a different experiment.

## Proposed ONE consolidated source-only next task — not live-approved

Prepare an owner-controlled minimal read-only diagnostic source and new focused mocks for **two bounded Google Cloud reads** in oldx-staging, using the existing pinned native Linux SDK with tokens never printed:

1. Historical Cloud Run request logs: one Cloud Logging Entries.List call, pageSize<=20, no pagination or retry, time 2026-12-03T16:15:00Z–16:35:00Z (around owner run 21:59 IST), exact service oldx-c2-gateway-h2ah, resource type cloud_run_revision, log run.googleapis.com/requests, GET and /healthz. Output only safe count/status summary and whether nextPageToken exists. A zero match is not proof there was no traffic because frontend 404, filter/access, retention or log delays can hide it.
2. Current Cloud Run v2 service GET for projects/oldx-staging/locations/asia-south1/services/oldx-c2-gateway-h2ah; compare without leaking root-only A3I receipt to Codex, and output only allowlisted flags: internal ingress, default URL enabled, READY, UID/revision consistent, exact expected pinned image digest matched. Do not print service URI, policies or metadata.

Require separate NEW SHA-specific owner approval before ANY Cloud query. Do not run old A3O audit or any Workflows execution. No IAM mutation, API enablement, secrets, redeploy, Product ON, public ingress or production. Use new root one-shot marker and journal; don't overwrite/reset old evidence. No private raw logs or receipts supplied to Codex; only synthetic fixtures for tests.

If no matching request logs and v2 service remains internal+enabled+READY with expected image, frontend/ingress 404 becomes more plausible but remains unconfirmed. If 404 appears in revision logs, review revision/handler routing. Further audit-log query only with new rationale and approval.

**Status:** A3T_OWNER_HTML_404_LOCAL_PASS; POST_A3O_HEALTH_NOT_PASS; POST_A3O_IAM_AND_WORKFLOW_CLEANUP_VERIFIED; POST_A3O_ONE_SHOT_CONSUMED; STEP05_ACTIVE; PRODUCT_OFF; PRODUCTION_OFF; G2/G4/G8/security/provenance/high CVE holds unchanged.
