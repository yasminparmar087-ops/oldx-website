# Bajuto / OLDX Step05 A2U — first private DEFAULT-OFF hosted prewrite gate

**3 December 2026 (IST)** | `security-hardening-review` | **SOURCE AND OWNER-RUNNER PREPARED; NO CLOUD GET/WRITE EXECUTED BY ASSISTANT** | **PRODUCTION OFF**

## Immediate reason for this bounded step
User replied "ok aagal vadho" to the narrowly described next *staging-only private DEFAULT-OFF* phase. This permits preparation and the new exact read-only prewrite, **not a production launch, feature enablement, speculative privilege grant or a broad CVE/provenance waiver**.

Existing [A2T non-deployable private OFF design](OLDX_STEP05_A2T_PRIVATE_OFF_NO_SECRET_FASTPATH_SOURCE_2026-12-03.md) is source-only and has **eleven new focused Python tests not yet executed**. A2R five exact caller permission tests **PASS_WITH_LIMITS/CONSUMED**, no repeat. Earlier four A2J image publication, A2L scans, A2N/A2O/A2P referrers/attachment reads, dedicated VPC and Cloud Run Service Agent direct membership remain frozen.

The original `deployment/four-role/manifest.json` still has `executionAllowed:false` and UNKNOWN secret IDs/URI/versions. It is **not a deployable manifest**. `bootstrap.mjs` independently shows `OLDX_H2AH_ENABLED=false` returns OFF before any secret read. Potential future OFF-only startup may omit nine secret mounts without claiming these are resolved for enabled product.

## Newly authored exact one-shot A2U owner runner
- [A2U source](../scripts/step05-a2u-four-off-prewrite-readonly-once.py) — Git blob `066966614afd3dbd7c1a1d8fa0ffc1fc1d576dd6`, 9066 bytes.
- [Seven NEW mock-only A2U tests](../scripts/step05-a2u-four-off-prewrite-readonly-once.test.py) — Git blob `f8c150da9e2793fb715ed0da15bdf3c32b0a0ea9`, 3048 bytes. **PREPARED, NOT EXECUTED.**
- Exact immutable A2T source commit `4d5862a79ece786e5bae0f5e82e0337b2c5c9f36` with **six hardcoded Git blob hashes**, for the A2T proposal generator, eleven tests, original four-role manifest, A2J pinned image proposal, `bootstrap.mjs` and `server.mjs`. The A2U runner downloads ONLY those six source files, verifies every Git blob and Python syntax, runs ONLY **eleven NEW A2T focused tests** and the **NONDEPLOYABLE A2T proposal**. If they fail, STOP **before** Cloud token or any Cloud API access.
- On source/tests PASS, check old A2R marker is root-owned 0600 with `A2R_ONE_SHOT=CONSUMED`. A separate exact root-only A2U one-shot marker `/root/.oldx-step05-a2u-four-off-prewrite-readonly-once-20261203` is atomically created and fsynced **before** token or Cloud Run GETs. Consume one time; no reset/automatic retry after partial or completed GET.
- Existing native WSL Google Cloud SDK and existing isolated config only; `--project=oldx-staging`, `--account=yasminparmar087@gmail.com`, no login or impersonation. No mandatory missing bundled Python.
- **Only four new REST GETs** with a fixed host `run.googleapis.com`, fixed project `oldx-staging`, region `asia-south1`, and these **four exact proposed current A2J service names**:
  | Role | GET service ID | Exact A2J image provenance is still pending |
  | --- | --- | --- |
  | Mediator | `oldx-c2-mediator-h2ah` | Current A2J frozen child |
  | Gateway | `oldx-c2-gateway-h2ah` | Current A2J frozen child |
  | Backend | `oldx-c2-backend-h2ah` | Current A2J frozen child |
  | Reader | `oldx-c2-kms-reader-h2ah` | Current A2J frozen child |
- For an individual service GET, HTTP 200 → `EXISTS_STOP`: **do not update** it; 404 → `NOT_FOUND_OR_NOT_VISIBLE`, which alone **does NOT independently prove true absence**; 401/403 or any unexpected response/error → fail closed. If four 404 results, record `READONLY_PREWRITE_COMPLETE_WITH_LIMITS`; a later **create-only** Cloud Run API POST avoids upsert/overwrite and MUST STOP on resource collision. No read body/tokens/errors printed or persisted, no old historical IAM sweeps or old marker deletes.

## Next distinct stage, after owner actual prewrite
1. If local **7 A2U + 11 A2T** tests PASS and four GET prewrite results support proceeding, preserve the one-shot result and stage source-only **Cloud Run v2 `services.create` `validateOnly=true`** for the **first Mediator** to validate the exactly pinned immutable image, private ingress, existing SA, OFF env, Direct VPC egress, min0/max1, no secret mounts. `validateOnly` is a distinct REST mode that does not persist cloud resources; it is not a hosted runtime test.
2. Only after owner-approved scoped risk/cost disposition for OFF-only exposure and successful validation: separately apply **create-only** to the first new private OFF Mediator; stop on first error or existing service. Four roles need not be deployed at once. No IAM broadening, public ingress, production, enabled product or seller/buyer data writes.
3. Hosted smoke needs genuine authenticated **internal** route: owner laptop's external HTTPS request cannot be assumed to pass internal ingress; Cloud Run GET service metadata and Ready state are not the same as `/healthz`. Do not claim 200 OFF / Product 503 hosted until properly reached and observed.
4. Existing 18 HIGH matches per image (12 distinct CVE IDs) and unverified independently witnessed build provenance remain **explicit source/security risks**. OFF-only staging eligibility is not the same as production release. Enabled service also still needs all nine Secret Manager mounts and independently governed controller trust, exact KMS/six Invoker edges and DNS/egress evidence.

### No-repeat and no-go
**A2U_STAGE=SOURCE_PREPARED_OWNER_EXECUTION_PENDING**, `A2U_7_NEW_TESTS=NOT_RUN`, `A2T_11_NEW_TESTS=NOT_RUN`, `A2U_GETS=NOT_RUN`, `A2R_OWNER_PASS_WITH_LIMITS_CONSUMED`; four A2J local/published images and A2L scans frozen; `STEP05=ACTIVE`, `G2/G4/G8/SECURITY/PROVENANCE/HOSTED=HOLD`, `PRODUCTION=OFF`.

## Official API support, not proof of project IAM/config
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/get
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create (`validateOnly` and `serviceId`)
- https://docs.cloud.google.com/run/docs/securing/ingress
- https://docs.cloud.google.com/run/docs/securing/private-networking
