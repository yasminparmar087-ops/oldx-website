# Bajuto Step05 — A3U actual PASS; Google Cloud Run reserved /healthz route likely cause (2026-12-03)

## Owner actual A3U (screenshot ~22:18 IST)

Two approved immutable sources SHA256 OK; `A3U_ONE_SHOT_MARKER=CONSUMED`.

```text
A3U_LOG_READ=NO_VISIBLE_MATCH
A3U_LOG_MATCHES=0
A3U_LOG_PAGINATION_PRESENT=NO
A3U_LOG_HTTP_404=0
A3U_LOG_HTTP_2XX=0
A3U_LOG_OTHER_HTTP=0
A3U_LOG_STATUS_UNKNOWN=0
A3U_SERVICE_READ=COMPLETE
A3U_INGRESS_INTERNAL_ONLY=MATCH
A3U_DEFAULT_URL=ENABLED_MATCH
A3U_SERVICE_UID=MATCH
A3U_RUNTIME_IDENTITY=MATCH
A3U_READY=MATCH
A3U_INVENTORY_GENERATION=MATCH
A3U_READY_REVISION=MATCH
A3U_REVISION_TRAFFIC=MATCH
A3U_PINNED_IMAGE=MATCH
```

Source: owner screenshot only. No A3U cloud writes. A3U read filter was exact owner-derived Gateway default URL plus `/healthz`, old time 2026-12-03T16:15Z..16:35Z, max20/no page/retry. Zero matches only for that precise filter; not definitive evidence no Cloud Run traffic. Control plane GET says current Gateway ready, private ingress, default URL enabled, immutable expected image and revision all match.

Previous owner `A3T` classified the single Workflows OIDC GET `/healthz` failure from private journal as HTML HTTP404 (`A3T_HTTP_ERROR=404_CONFIRMED`, body HTML, Content-Type HTML); temporary Invoker and Workflow cleanup VERIFIED; that live one-shot marker CONSUMED. No replay, no marker reset.

## NEW OFFICIAL ROOT-CAUSE CLUE — Google Cloud Run reserved URL paths

**Google Cloud Run Known Issues, last updated 2026-12-02:** Category URL > Reserved URL paths: paths starting with `/_ah/` and **some paths ending in `z` are reserved**; to avoid conflicts Google recommends avoiding **all** paths ending in `z`.

https://docs.cloud.google.com/run/docs/known-issues#reserved-url-paths

The present Gateway source `functions/staging-marketplace/four-role/server.mjs` has an exact GET `/healthz` route which returns **HTTP200 JSON** even when default OFF, before auth/bound application logic. Dockerfile.gateway runs gateway.mjs > server.mjs. A3T HTML HTTP404 plus 0 exact matching request logs, healthy pinned service and reserved-path official warning **strongly suggests `/healthz` is intercepted before the application handler**, not a wrong IAM grant. This is a strong hypothesis, **not yet direct verified proof** for this exact deployed service.

Google Cloud public Issue Tracker issue 554732235 (2026-08-31 Google support comment) describes matching `/healthz` + Google frontend HTML404 with no revision logs and recommends renaming path to `/health-check` or `/status`: https://issuetracker.google.com/issues/554732235 . Community examples confirm similar successful fix; these are corroborating anecdotes, not independent proof for OLDX. Official same-project Workflows-to-internal Cloud Run invocation and default run.app URL are supported: https://docs.cloud.google.com/workflows/docs/calling-run-functions . Do NOT relax ingress to public or grant project-wide Invoker.

## Faster next step — ONE consolidated LOCAL Codex source-only task; no Cloud calls now

1. Resume from latest verified HEAD and read AGENTS.md/current handoff/this document. Review all relevant `/healthz` uses in `functions/staging-marketplace/four-role/server.mjs`, Gateway configuration, Workflows health scripts, contract tests, image copy/provenance/attestation. Distinguish platform-facing routes from legacy/local test compatibility; avoid broad mechanical replacement.
2. Implement minimal **`GET /health`** (or `/status`) handler returning exactly existing bounded default-OFF JSON semantics. Prefer retaining `/healthz` as an internal/local backward-compatible alias only if needed for existing tests, but never call any `z`-ending path via Cloud Run `run.app` again. Do not enable other Gateway routes or change Product/Production/security gates.
3. Revise **new** future PRIVATE/OFF hosted health runner source to target `/health` and narrow conditional Invoker IAM `request.path` accordingly. Do NOT alter or reuse already consumed A3J/post-A3O/A3U one-shot scripts/markers, approval labels or existing owner-private evidence. Design a **new** unique one-shot marker/name for any separately approved future hosted attempt. Keep time-based IAM, ETag cleanup, one execution, caller OIDC and default OFF.
4. Run only impacted focused local tests for OFF health response and routing; keep previously verified unimpacted groups intact. Check source-provenance/image closure: deployed immutable Gateway image **will not change** until a separately approved, independently verified **new Gateway image build/publish + staging OFF revision deploy** occurs. Avoid rebuilding all four roles by default; if source closure requires broader work, report exact dependencies before acting.
5. Commit/push source-only changes + receipt to branch `security-hardening-review` and update Issue #17; report source SHA, test evidence, exact minimal build/deploy/health plan, approvals and residual risks. Do not execute Cloud writes, build/push image or test hosted health without new owner approval.

## Security/approval boundary

Owner approval for A3U two reads was consumed. A3U root marker `/.oldx-step05-a3u-gateway-two-reads-once-20261203` (actual under `/root/`) must remain untouched. Prior A3G..A3O and post-A3O health markers preserved. No IAM/public ingress/production changes. Source-only development does not establish a running `/health` endpoint in Cloud; new built digest, scan, provenance and guarded deployment remain pending and require approval. All G2/G4/G8, HIGH CVEs, custody, inherited effective IAM and launch HOLD unchanged.

**Checkpoint:** A3U_OWNER_PASS_LOG_NONE_SERVICE_ALL_MATCH | OFF_HEALTH_HTTP404_HTML | RESERVE_PATH_Z_LIKELY_CAUSE | SOURCE_ONLY_ROUTE_FIX_NEXT | STEP05_ACTIVE | PRODUCT_OFF_PRODUCTION_OFF.
