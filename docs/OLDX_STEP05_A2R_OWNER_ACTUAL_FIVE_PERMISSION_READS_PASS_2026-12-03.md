# Bajuto Step05 A2R — owner actual five-permission test PASS WITH LIMITS (3 Dec 2026)

**Repository:** `yasminparmar087-ops/oldx-website` | **Branch:** `security-hardening-review` | **Mode:** owner-root WSL read-only `testIamPermissions` | **Production:** OFF

## Exact screenshot evidence
The owner shared a root WSL terminal screenshot showing the **corrected** frozen GitHub runner, after an earlier A2R premarker Python-path stop was resolved without reinstalling SDK:

```text
A2R_CORRECTED_SOURCE_HASHES_AND_SYNTAX=PASS
Ran 4 tests in 0.003s
OK
A2R_NEW_FOCUSED_TESTS=PASS
A2R_ONE_SHOT_MARKER=CONSUMED
A2R_CLOUD_RUN_CREATE=RETURNED
A2R_CLOUD_RUN_UPDATE_PROJECT_HINT=RETURNED
A2R_MEDIATOR_ACTAS=RETURNED
A2R_GATEWAY_ACTAS=RETURNED
A2R_BACKEND_ACTAS=RETURNED
A2R_READER_ACTAS=RETURNED
A2R_CALLER=EXACT_EXISTING_OWNER_ACCOUNT
A2R_PERMISSION_TESTS=5
A2R_PROJECT_UPDATE_RESULT_IS_NOT_EXISTING_SERVICE_EFFECTIVE_PERMISSION
A2R_IAM_DENY_PAB_CONDITIONS_NOT_INDEPENDENTLY_AUDITED
A2R_NO_IAM_OR_CLOUD_RESOURCE_WRITES_PRODUCTION_OFF
A2R_RESULT=PERMISSION_PROJECTION_RETURNED_WITH_LIMITS
A2R_CORRECTED_COMMAND_EXIT_SUCCESS
PRODUCTION=OFF
```

The verified **corrected** script Git blob `b2f5e625742a3555d12020da0b146ba8c587270c` and four new recovery tests blob `f85b080659626adc7789a0ccf545e78819252088` were hash-checked before the owner command; this is screenshot evidence of a successful **single owner-run five-call scope**, not independently downloaded private IAM JSON. Previous source-only old 11 focused A2R tests had already passed on the owner's first attempt and were not re-run here.

## Precisely what PASS means
One read-only Resource Manager `testIamPermissions` POST with `run.services.create` and `run.services.update` returned both permissions at the **project scope**. Four separate service-account `testIamPermissions` POSTs returned `iam.serviceAccounts.actAs` for the exact proposed Mediator, Gateway, Backend and Reader runtime SAs. Existing owner principal `yasminparmar087@gmail.com` was explicitly pinned in the CLI request. The five checks indicate the requesting caller's projection at the specific resource and time; neither a positive project-level update hint nor `actAs` means an exact existing Cloud Run service can be updated/deployed, or that hierarchical deny/PAB/conditions, service-specific Invoker, secret IAM, or private connectivity have been independently audited.

**Outcome:** `A2R_OWNER_RUN_COMPLETE_PASS_WITH_LIMITS`; previously-open **deployer project create + four SA actAs permission-projection subgate CLOSED**; no role grants or Cloud Run write performed. The distinct `/root/.oldx-step05-a2r-deployer-four-sa-readonly-once-20261203` marker is **CONSUMED**, and previously consumed A2J/A2K/A2L/A2N/A2O/A2P markers retain their historical status. **DO NOT RUN A2R AGAIN; DO NOT delete/reset its marker or run the four new tests again.**

## Remaining distinct Step05 gates (not closed)
1. **Image security/provenance:** A2J four published immutable current-source children + A2L scans complete. Four scans showed 57 matches/18 HIGH/0 Critical per role (12 distinct HIGH CVEs). No blanket CVE waiver. Current images owner-locally built/pushed and independently trusted build provenance unverified; prior A2N/A2O/A2P metadata reads consumed; do not repeat.
2. **Runtime secrets/config:** `deployment/four-role/manifest.json` still has unknown Secret Manager IDs and numeric immutable versions for four runtime configs, four controller-trust anchors and one Backend cursor-key mount; independently governed signer/controller ownership and file permission remain unknown.
3. **Per-target IAM:** Six proposed caller→destination Invoker edges have not been proven effective; project-level deployer update projection does not prove existing service operations or deny/PAB constraints.
4. **Private hosted routing:** dedicated VPC/subnet/PGA verified earlier, but actual Cloud Run internal `run.app` DNS, VPC `all-traffic` route, restricted egress and HTTPS identity/Invoker still untested.
5. **New hosted default-OFF four-role deploy/health, later bounded enabled synthetic seller/buyer acceptance, release G2/G4/G8/security/production cost/GO decisions:** distinct owner decisions; **none authorized by A2R.**

**Fast next work:** reconcile exact secret ID/version/custody metadata and private six-edge origin→destination DNS/egress **source-only**, using existing A2Q/manifest without IAM/Secret Manager calls; separately propose the smallest new owner-authorized metadata-only inspection if evidence cannot be found. Preserve existing `executionAllowed:false`, `OLDX_H2AH_ENABLED=false`, internal ingress and Production OFF. No new SDK, VPC creation, Docker/image scan/registry GET, IAM grant, Cloud Run deploy, Firebase/Firestore write, signing or Billing mutation.

## Source references
- [A2R premarker incident and corrected source](OLDX_STEP05_A2R_PREMARKER_PYTHON_STOP_FASTPATH_2026-12-03.md)
- [A2Q remaining gates](OLDX_STEP05_A2Q_AFTER_A2P_HOSTED_PREDEPLOY_SOURCE_GATE_2026-12-03.md)
- [Four-role source-only manifest](../deployment/four-role/manifest.json)
- [Corrected A2R read-only source](../scripts/step05-a2r-deployer-four-sa-readonly.py)
