# Bajuto Step05 A3B — owner approved three additional private OFF staging service creates, local runner ready

**Owner approval date:** 2026-12-03 IST. Branch: `security-hardening-review`.

## Specific owner decision
In this chat, after the precise three-service A3A approval question, the owner responded **"ha manjuri chhe"**. This approves exactly the **Gateway, Backend and Reader** NEW staging Cloud Run service creations in project `oldx-staging`, region `asia-south1`, private/internal-only, `OLDX_H2AH_ENABLED=false`, with existing current A2J immutable Linux/amd64 digests and dedicated existing runtime SAs, existing VPC/subnet, no public IAM, min0/max1, no secrets, possible Cloud Run costs, and bounded HIGH/provenance residual risk accepted for this OFF-only staging diagnostic. **Not approved:** production, enabled Product, service replacement, IAM writes/grants, public ingress, H2AD old Scheduler reuse, secrets, remaining CVE or trusted-build provenance release waiver, or other service resources.

### Exact target identity from frozen A3A source-only proposal
See `deployment/four-role/a3a-three-remaining-private-off-owner-decision-source-only.json` (historical source-only `executionAllowed:false` left UNCHANGED) and `deployment/four-role/a2j-four-immutable-images-pinned-proposal.json`:
- Gateway: `oldx-c2-gateway-h2ah`, runtime SA `oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com`, current image child `sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478`, 512Mi.
- Backend: `oldx-c2-backend-h2ah`, runtime SA `oldx-c2-product-backend@oldx-staging.iam.gserviceaccount.com`, image `sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea`, 1Gi.
- Reader: `oldx-c2-kms-reader-h2ah`, runtime SA `oldx-c2-kms-reader@oldx-staging.iam.gserviceaccount.com`, image `sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e`, 512Mi.

All three use private ingress `INGRESS_TRAFFIC_INTERNAL_ONLY`, `invokerIamDisabled:false`, `ALL_TRAFFIC` existing Direct VPC egress `oldx-c2-staging-private-vpc` and subnet `oldx-c2-staging-asia-south1`, one container, max concurrency1, `/nodejs/bin/node` + role entrypoint, port8080, startup `/healthz`, min0/max1, OFF env and no secret mounts. Existing Mediator A2W create and A2Z control-plane + direct IAM evidence MUST NOT be repeated.

## New A3B local owner runner prepared; NOT Cloud-executed
Artifact: `step05-a3b-three-private-off-create-once.py`, prepared in conversation and provided to Owner as a downloadable file; **SHA-256 `f0ab2e2c17c6acfda167b5fef0aafc70e814082b171b4cc7d4bfd10e9105974a`**, Git-style blob `3f26bedb5ce37f960af7c9551595e788edd9a73f`. Local file source **is not yet committed to this repository**; this document records its identity so that later source changes cannot be passed off as the same verified runner. Do not falsely claim it was GitHub-hosted.

The runner checks old A2W consumed one-shot marker + exact root-only operation receipt, source constants and owner root WSL native SDK; then **for each role, in order Gateway → Backend → Reader**:
1. Fail-closed preflight verifies absence of **all three A3B markers and receipts**. Never reset/replay any marker.
2. Create **new role-specific root-owned 0600 one-shot marker BEFORE owner OAuth or any Cloud API**; if the marker exists STOP without new POST.
3. Fetch one fresh owner token using the already working native WSL SDK, then one exact Cloud Run v2 GET of target service name. 200 = occupied STOP; 404 = NOT_FOUND_OR_NOT_VISIBLE only (not proof of absence), 403/other = STOP.
4. Attempt at most **one** Cloud Run v2 `services.create?serviceId=EXACT_ROLE` POST, **no validateOnly, no allowMissing, no PATCH/upsert**, and process 409 as permanent STOP; no retries or fallback. Persist returned Operation ID and safe metadata into a distinct root-only 0600 receipt. A submitted long-running operation is **not** a Ready or health proof.
5. On any unexpected response, timeout, auth error or ambiguous status STOP remaining roles immediately and preserve consumed marker/receipt. Do not replay any A3B POST, even if outcome is unknown.

The source has exactly one GET request method and one POST-create request method, no `setIamPolicy`, PATCH, PUT or DELETE, and never prints OAuth token. Markers/receipts remain in root home, not GitHub.

### Local offline evidence, actual
- `python3 -m py_compile` passed for new runner.
- **12/12 distinct new local mocked tests PASS**: pin/role identity; OFF/private payload; no upsert URL; HTTP200 occupied STOP; HTTP404 ambiguity label; HTTP403 STOP; POST409 one-shot STOP; root receipt safely redacted and status; bad Operation STOP; marker-before-auth and stop-on-first-error; unique exclusive marker creation; public boolean false invariants.
- Test artifact `test_step05_a3b_three_private_off_create_new.py`, SHA-256 `b304a1dc161df9d38507a2542f6554e007ee48c51813d950c0e9c495312b0e87` (local; not yet GitHub-committed).
- No owner WSL A3B command yet; `CLOUD_POSTS=0` performed by assistant and `A3B_OWNER_CLOUD_STATUS=NOT_RUN`. Offline tests do not prove hosted execution.

Owner desktop ONE command after placing the downloaded runner beside previous files:
```bash
printf '%s\n' 'f0ab2e2c17c6acfda167b5fef0aafc70e814082b171b4cc7d4bfd10e9105974a  step05-a3b-three-private-off-create-once.py' | sha256sum -c - && python3 -B step05-a3b-three-private-off-create-once.py --owner-approve-a3b-three-private-off-staging-creates-once
```
**This is authorized to create up to three NEW staging Cloud Run services and may incur usage charges.** Treat `A3B_RESULT=THREE_CREATE_OPERATIONS_ACCEPTED_NOT_SERVICE_READY` as accepted Operations ONLY, not ready or productive. On any STOP DO NOT retry; first inspect consumed role markers and saved operation receipts using a new scoped read-only reconciliation.

## No-repeat and open release boundaries
Do NOT repeat A2J build/push, A2L scans, A2N/A2O/A2P OCI/attachment checks, A2R IAM, A2U four GETs, A2V validation, A2W Mediator create, A2X/A2Y/A2Z, or H2AD9 Scheduler failure. Next would be a *separate bounded* exact-Operation read-only reconciliation and configuration/direct-IAM checks for **only the newly accepted roles**. Previously frozen proposal stays non-executable; production stays OFF. Inherited IAM, actual authenticated private HTTP, routing, six Invoker edges, nine secret mounts, trusted builder image provenance, recorded HIGH findings and G2/G4/G8 remain HOLD.

Official reference: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create
