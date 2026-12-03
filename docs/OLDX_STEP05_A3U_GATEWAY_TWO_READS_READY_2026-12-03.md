# Step 05 A3U Gateway read-only diagnostics ready for owner review

A3T confirmed HTTP 404 with an HTML body and Content-Type. The preceding health attempt's marker is consumed, and temporary Invoker and Workflow cleanup were verified. The historical failure point remains unknown. This source-only follow-up started at `efe2d736e8a3a5493bacb2edd7b7a453db94055f`. [Owner A3T checkpoint](OLDX_STEP05_A3T_OWNER_HTML404_SOURCE_FACTS_NEXT_READONLY_DECISION_2026-12-03.md)

## Scope and evidence limits

- One Cloud Logging `Entries.List` request for Gateway revision request logs in `oldx-staging/asia-south1`. The exact existing Gateway name, `GET`, and owner-held default root plus `/healthz` are fixed. The historical interval is `2026-12-03T16:15:00Z` inclusive through `2026-12-03T16:35:00Z` exclusive. Page size is 20. The response projection requests only HTTP status and pagination. No retries or additional pages. A page token means the page is incomplete. No visible match leaves the cause unresolved, including under log visibility, retention, exact URL filtering, and frontend 404 scenarios. A matching 404 is historical revision-log evidence within the filter, without an execution-ID correlation. [Logging API](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list) · [Cloud Run 404 troubleshooting](https://docs.cloud.google.com/run/docs/troubleshooting#http_404_not_found)
- One Cloud Run v2 `services.get` on `oldx-c2-gateway-h2ah` in `oldx-staging/asia-south1`. Output reports internal-only ingress, default URI setting and identity match, readiness, inventory UID and generation, runtime service account, ready revision and traffic, and the exact pinned digest as flags. The owner-local A3I receipt supplies the comparison identity and URL. Configuration at read time does not establish configuration at the time of the 404, health reachability, or image provenance. [Cloud Run v2 service fields](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services)
- The script verifies the sibling runner at SHA256 `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b` and reuses its guarded inventory reader, native SDK authentication, bounded TLS transport and durable local journal utilities. It never runs the sibling's CLI. The SDK captures the access token in memory. The diagnostic creates a new exclusive root marker and mode-0600 sanitized journal before the API reads. Only fixed labels and bounded counts are displayed or stored. The diagnostic never reads the private post-A3O execution journal or saves raw log responses, service URLs, tokens or IAM policies.

A failed or unavailable Logging read still permits the independent service read if journaling remains available. A partial or unavailable result consumes the one-shot marker. Keep all old and new markers. No additional Cloud steps are authorized. The diagnostic source uses no Workflow or IAM operations and does not change Cloud Run, Product or Production.

## Verification and owner approval

Runner `scripts/step05-a3u-gateway-two-reads-once.py` has SHA256 `5060df07e55726ad233c1bf0e934d43bbdc3d2993fe6a5c03ab289941e707bcd`. Eleven new focused synthetic tests, Python compilation and whitespace checks passed. No prior tests, real SDK calls, actual private receipt reads or Cloud operations ran. Live response shapes and permissions remain unverified. Step 05 remains ACTIVE, hosted/security HOLD, Product and Production OFF.

Separate owner approval must explicitly cover this exact SHA256, one bounded historical Logging read, one exact current Gateway configuration read, and the local private marker and journal.

**NOT TO RUN until separate owner approval for this exact SHA256.** From the updated repository root in owner root WSL with the existing authenticated SDK configuration, run once and share only the A3U result lines.

```bash
printf '%s\n' '5060df07e55726ad233c1bf0e934d43bbdc3d2993fe6a5c03ab289941e707bcd  scripts/step05-a3u-gateway-two-reads-once.py' | sha256sum -c - && python3 -I -B scripts/step05-a3u-gateway-two-reads-once.py --owner-approved-a3u-two-gateway-reads
```
