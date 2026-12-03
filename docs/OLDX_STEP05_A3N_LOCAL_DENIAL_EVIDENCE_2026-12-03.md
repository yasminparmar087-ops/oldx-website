# Step 05 A3N denial evidence and local diagnostic

Starting checkpoint `7c258c4` on `security-hardening-review`. A3M owner PASS locates the broad authorization match in a structured ERROR string. The matching text, HTTP result, permission and denial point remain unknown. A3J failed its health check and completed guarded Workflow and Invoker cleanup.

## What A3J's source establishes

The original A3J, A3K and A3L Desktop scripts matched their recorded hashes, and the tracked A3M script matched its published hash. The A3J source and sanitized owner receipt establish the following.

| Hypothesis | Source evidence and limits |
| --- | --- |
| OIDC token acquisition, identity or audience | A3J created the Workflow with the same-project Mediator service account and read back its ACTIVE state, service account and exact generated YAML. The YAML specifies an OIDC-authenticated GET to the validated Gateway service root plus `/healthz`, with the root itself as the audience. This checks the configuration pattern. No token claims, token acquisition outcome or request authentication result survived in the terminal receipt. The deployment account and the Workflow execution identity serve different purposes. [Workflow identity](https://docs.cloud.google.com/workflows/docs/authentication) · [Workflows HTTP authentication](https://docs.cloud.google.com/workflows/docs/authenticate-from-workflow) |
| Cloud Run Invoker or propagation | A3J added an unconditional direct Invoker binding for the Workflow account on this Gateway and compared the immediate policy readback, including its ETag. Execution followed without a propagation wait or an effective permission check. IAM policy updates propagate asynchronously. Timing and the direct binding cannot establish the result of the historical authorization check. [IAM access change propagation](https://docs.cloud.google.com/iam/docs/access-change-propagation) · [Workflows troubleshooting](https://docs.cloud.google.com/workflows/docs/troubleshooting) |
| Cloud Run ingress | A3J reused the A3I checks for an internal-only Gateway and the service's HTTPS `run.app` root. Google documents same-project Workflows using the default URL as an internal source. A3K matched zero Gateway entries under its exact filter and window. That result cannot locate the refusal, rule out a request before revision logging, or establish a VPC failure. [Cloud Run ingress](https://docs.cloud.google.com/run/docs/securing/ingress) · [Cloud Run troubleshooting](https://docs.cloud.google.com/run/docs/troubleshooting) |
| Other or unknown | A3J persisted terminal state and health outcome without the execution error object. A3K matched a broad regex over serialized fields. A3L's selected-key traversal omitted the triggering text according to the A3M output. A3M gives neither message provenance nor an error class. |

## Smallest next action

A3N reuses the SHA-pinned A3M receipt reader for root-owned, regular mode-0600, bounded A3K evidence with its original project, schema, zero-write counters and execution labels. It processes only string values within the structured ERROR payload that reproduce A3K's regex. The fixed vocabulary distinguishes explicit token acquisition denial wording, documented service authentication wording, documented invocation-denial wording, explicit ingress refusal wording and an HTTP authorization-response phrase. A bare denial, unrelated number, or unfamiliar phrase remains generic. Multiple recognized classes stay unresolved. An absent expected ERROR-string hint stops the run. The classifier reports wording classes even for quoted or embedded messages, so a match alone cannot prove message origin, HTTP status, permission evaluation, or cause. [Cloud Run troubleshooting](https://docs.cloud.google.com/run/docs/troubleshooting) · [Workflows HTTP errors](https://docs.cloud.google.com/workflows/docs/reference/stdlib/http/get)

Ten focused synthetic tests and Python compilation passed. The owner run is pending. From the updated repository root in owner root WSL, run the following after reviewing the source. Share only its fixed output lines.

```bash
printf '%s\n' '05646442c2191f7cff51de04f2a2b521484f7e7b5749e7471cb3901ced8b7f1c  scripts/step05-a3n-local-denial-class.py' | sha256sum -c - && python3 -I -B scripts/step05-a3n-local-denial-class.py --a3n-local-denial-class-only
```

## Conditional existing audit evidence

One `GenerateIdToken` Data Access read is useful only as a separately approved follow-up if A3N still leaves token acquisition in question and the owner already has access to relevant existing records. It can supply corroborating historical evidence for the token request path. Defer it for now. The sole target is the A3J Workflow service account (`CALLER` in the verified source). The expected requester is the Google-managed Workflows service agent for the A3J project, resolved locally from the source project number. Select the staging project's Data Access log and use the following filter template. Substitute exact source-derived values privately for the angle-bracketed fields. The two timestamps shown are the verified outer A3K window. If the owner already has narrower reliable execution bounds, use them within that window. The A3J journal source does not preserve event timestamps.

```text
log_id("cloudaudit.googleapis.com/data_access")
protoPayload.serviceName="iamcredentials.googleapis.com"
protoPayload.methodName="GenerateIdToken"
timestamp >= "2026-12-03T14:15:00Z"
timestamp < "2026-12-03T14:55:00Z"
protoPayload.authenticationInfo.principalEmail="<A3J project's Workflows service agent>"
(
  protoPayload.resourceName="projects/-/serviceAccounts/<A3J CALLER>"
  OR protoPayload.resourceName="projects/oldx-staging/serviceAccounts/<A3J CALLER>"
  OR protoPayload.request.name="projects/-/serviceAccounts/<A3J CALLER>"
  OR resource.labels.email_id="<A3J CALLER>"
)
```

Limit the follow-up to one Logging entries-list request for `projects/oldx-staging` with a page size of 10, no pagination, no retries and no broadened identity or time filters. Request only status code, authorization permission/granted fields and a pagination indicator in the response projection. Keep them owner-local and share only fixed outcomes for denied, succeeded, no visible match, ambiguous/incomplete or read unavailable. A matching nonzero denial supports a token-acquisition hypothesis if correlated to the A3J attempt. A matching success supports only token issuance for that record. Neither establishes token audience acceptance, Cloud Run Invoker evaluation or ingress behavior. This audit path has no established execution-ID correlation and can miss records with a different principal, resource representation, service implementation, retention or viewer visibility. Data Access coverage at the historical time is unverified. Do not enable logging or make any configuration change to pursue this read. [Service Account Credentials audit logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds) · [Data Access configuration and access](https://docs.cloud.google.com/logging/docs/audit/configure-data-access) · [AuditLog fields](https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog)

Codex did not open the private A3K evidence or A3J journal. No Cloud operations, prior tests or one-shot stages were run. Step 05 remains ACTIVE. Hosted/security gates remain HOLD. Product and Production remain OFF.
