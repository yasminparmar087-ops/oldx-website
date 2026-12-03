# Bajuto Step05 A3G actual PASS and A3H new read-only remainder-only handoff — 2026-12-03

Branch: `security-hardening-review`; project: `oldx-staging`; region: `asia-south1`; Production/Product OFF.

## Owner actual screenshot 19:45 IST

Owner root Ubuntu WSL executed the exact approved A3G one-shot two-API enable packet. Screenshot confirms:

```text
A3G_ONE_SHOT_MARKER=CONSUMED
Operation "operations/acat.p2-38472235077-1d401136-aff0-488c-a426-c2d9fe598b48" finished successfully.
A3G_ENABLE_CLI=SUCCESS
A3G_workflows.googleapis.com=ENABLED
A3G_workflowexecutions.googleapis.com=ENABLED
A3G_RESULT=BOTH_WORKFLOWS_APIS_ENABLED_VERIFIED
A3G_PRODUCT_OFF_PRODUCTION_OFF_NO_IAM_NO_WORKFLOW_CREATE
```

**A3G PASS, one-shot marker consumed. Never repeat A3G.** Do not repeat already-consumed A3E/A3F or earlier A2Z/A3B/C/D/A2J etc. The A3G screenshot contains no Workflows creation, no IAM mutation and no hosted /healthz evidence.

## A3H only necessary remaining read-only preflight

Existing A3E was consumed **at first disabled API state check**. It never queried the Gateway actual default run.app URI, exact temporary Workflow name or Gateway service-level IAM ETag. Now the two APIs are enabled, **do not repeat A3E's already-consumed earlier checks**.

New locally prepared **A3H separate three-GET-only owner script**:
- Filename: `step05-a3h-gateway-workflows-remainder-readonly-once.py`
- Exact SHA256: `fa2bca5f5f3b4615ca465c67ff184132194e65d0049f020ee9e970b5a386b3fe`
- Local Python compile PASS; **15/15 NEW focused mock tests PASS** (not a real Cloud run); accompanying test file `test_step05_a3h_remainder_readonly_new.py` SHA256 `cbe7bc5059fd5210632e6445a47bde7dd5a39acc399394c8b816dea5dd69d7c7`.
- **Artifact source**: downloadable ChatGPT Task 35 attachment; script source not yet committed in GitHub. No cloud execution claimed.

The A3H script (in the earlier root WSL Desktop working directory) checks root WSL, native Google SDK and existing A3G consumed marker; consumes a distinct root-only 0600 A3H marker **before authentication or new Google GET**, no retries. It obtains the owner token without printing credentials. Maximum **3 allowed new cloud GETs only**:

1. Cloud Run v2 exact `oldx-c2-gateway-h2ah` service GET: verify still private/DEFAULT-OFF/ready, pinned immutable A2J digest, correct Gateway SA, 8080/http1, dedicated VPC ALL_TRAFFIC, no mounts, extract actual `https://*.run.app` root URI from Cloud Run output (do not guess).
2. Workflows v1 exact `oldx-step05-a3e-one-gateway-off-health-20261203` GET: require HTTP 404 `NOT_FOUND_OR_NOT_VISIBLE`. HTTP200 occupied and 403/other errors STOP. A later create-only request must independently guard collisions and may still STOP.
3. Cloud Run v2 exact Gateway `:getIamPolicy?options.requestedPolicyVersion=3`: require valid ETag, no direct public bindings; keep policy/etag/real URI and Gateway UID in private root-only 0600 receipt, never paste/upload raw policy or tokens.

No Service Usage list/check repetition, no A3G repeat, no Workflows creation, no IAM write, no hosted HTTP request. New receipt `/root/.oldx-step05-a3h-workflows-gateway-remainder-readonly-20261203.json`; new marker `/root/.oldx-step05-a3h-workflows-gateway-remainder-readonly-once-20261203` (never reset). On any stop/timeout/partial outcome, preserve receipts and use **new separately designed reconciliation**, never rerun. Exact owner Desktop command after downloading the script file to Desktop:

```bash
printf '%s\n' 'fa2bca5f5f3b4615ca465c67ff184132194e65d0049f020ee9e970b5a386b3fe  step05-a3h-gateway-workflows-remainder-readonly-once.py' | sha256sum -c - && python3 -B step05-a3h-gateway-workflows-remainder-readonly-once.py --a3h-remainder-readonly-once
```

Expected `A3H_RESULT=READONLY_REMAINDER_PASS_PRIVATE_OFF_HEALTH_NOT_YET_RUN`; **not** the hosted HTTP proof. Avoid posting receipt contents: summary output only.

## After A3H owner actual PASS

Previously approved *one* temporary Workflows OIDC `GET /healthz` to currently deployed **new** Gateway with workflow identity `oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com`, exact-only invoker grant if absent, one execution, and identity-safe guarded cleanup. Implement separate write-stage source only after A3H actual current URL/UID/ETag/occupancy is known, strict stale-ETag CAS. Existing Workflows service APIs enabled does not constitute hosted private HTTP validation. Do not use old H2AD9 Scheduler or public ingress; no enabled Product/Production. Any ambiguous timeout, partial IAM operation or workflow operation must stop and reconcile, never retry blindly.

Still HOLD: inherited/effective IAM, remaining role Invoker edges, nine enabled-only secret versions/custody, trusted provenance, residual 18 HIGH per image /12 distinct CVE IDs from A2L, G2/G4/G8, Step05 final and production launch.

Official API methods:
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
- https://docs.cloud.google.com/workflows/docs/reference/rest/v1/projects.locations.workflows/get
- https://docs.cloud.google.com/run/docs/reference/rest
- https://docs.cloud.google.com/workflows/docs/authenticate-from-workflow
