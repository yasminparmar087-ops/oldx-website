# Bajuto Step05 A2Y owner actual per-field results — single omitted Invoker field, next A2Z two exact READs

**2026-12-03 IST** | branch `security-hardening-review` | owner root WSL screenshot | staging-only `oldx-staging / asia-south1`; **Product/Production OFF**.

## Exact new evidence (no repeat)
Owner ran SHA-verified `step05-a2y-mediator-mismatch-one-readonly.py` SHA256 `9e79bfa05df2dafd61a88189423f16bec1809f5055629dd0e7632c2baf545bdb`, using previously hash-pinned A2X owner-tested module SHA256 `caf24e83e1b413ef3d1ad338482d4c04ab087a31d6f432accd60739378fbc63f`. Screenshot reports:
- `A2Y_ONE_EXACT_MEDIATOR_SERVICE_GET=HTTP_200`
- **PASS (13):** `INGRESS_INTERNAL`, `SINGLE_CONTAINER`, `RUNTIME_SA`, `IMMUTABLE_IMAGE_DIGEST`, `PRODUCT_ENABLED_FALSE`, `SCALING_MIN_ZERO`, `SCALING_MAX_ONE`, `VPC_EGRESS_ALL`, `SINGLE_NETWORK_INTERFACE`, `VPC_NETWORK_EXACT`, `VPC_SUBNET_EXACT`, `REVISION_CONCURRENCY_ONE`, `NO_SECRET_MOUNTS_OFF`.
- **Only strict mismatch:** `A2Y_INVOKER_IAM_NOT_DISABLED=MISMATCH`, diagnostic `A2Y_INVOKER_FIELD=ABSENT_POSSIBLE_FALSE_DEFAULT_UNPROVEN`, `A2Y_A2X_STRICT_MISMATCH_COUNT=1`. It is **ABSENT**, not explicit `true`; initial A2V/A2W immutable create source supplied `invokerIamDisabled:false`.
- `A2Y_TERMINAL_CONDITION=SUCCEEDED`; `A2Y_LATEST_READY_REVISION=PRESENT`; `A2Y_RECONCILING=UNKNOWN_OR_TRUE`; `A2Y_REVISION_READY=NOT_VERIFIED`. The current A2Y formatter uses strict `is False`, so an omitted `reconciling` is classified UNKNOWN, not proven TRUE.
- `A2Y_READONLY_GETS=1 CLOUD_WRITES=0 IAM_WRITES=0 PRODUCT_OFF_PRODUCTION_OFF`; NO RELEASE GO.

## Source/API explanation, with bounded confidence
Reviewed repo `AGENTS.md`, current handoff, A2J pinned image proposal, frozen A2V body (blob `36d5443599eacd2d75f60074c88b431168f2107d`), A2W runner (blob `7fadfc5e24f8d2374d5b75704fe6bb376d38fa25`), A2T private-OFF analysis, manifest and original A2X/A2Y Python source. A2X/A2Y mistakenly check `s.get('invokerIamDisabled') is False`; omitted optional Protobuf JSON `false` becomes Python `None`. Google Cloud Run v2 says `invokerIamDisabled` is an optional bool that **disables** the IAM invocation permission check when true; its normal default is to enforce the check. ProtoJSON can omit default boolean values. **An absent bool is compatible with default false**; it is not evidence of public access, nor does it independently prove absence of direct/inherited public IAM bindings. No IAM modification or redeploy is justified by this sole mismatch. Likewise the omitted `reconciling` boolean may mean default false, but independent generation/revision agreement is still required to conclude metadata readiness.

Official references:
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
- https://docs.cloud.google.com/run/docs/securing/managing-access
- https://protobuf.dev/programming-guides/json/
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/getIamPolicy (this returns service-local policy **excluding inherited IAM**).

## Exact next A2Z bounded read-only stage, pre-written and locally mocked
Deliver owner desktop script `step05-a2z-mediator-iam-ready-readonly.py`, local SHA256 `1d7f07621d479ef6eab0cf027d9193b30b04e2b6e36a222751aef4d99351de3a`. It verifies owner-tested A2X script hash/identity, root-only A2W marker/receipt and existing owner WSL gcloud authentication. At most **2 new scoped Cloud Run GETs**: (1) exact Mediator Service, extracting previously *unreported* `observedGeneration` vs `generation` and `latestReadyRevision` vs `latestCreatedRevision`, terminalCondition and `reconciling`; (2) exact Mediator `services.getIamPolicy?options.requestedPolicyVersion=3` (only if configuration check passes) to ensure no direct `allUsers`/`allAuthenticatedUsers` binding in any role. No previous Operation GET, no old A2X/A2Y test suite, no IAM mutation, no SDK replacement, no public permission or health invoke. A2Z does **not** establish absence of *inherited* IAM, full network invocation or final Product safety.
Python syntax compilation PASSED, and **seven isolated local mock assertions** PASSED on omitted boolean/default-ready, explicit true, public ingress, in-progress reconcile, direct public IAM binding detection, and generation drift. No owner A2Z cloud call yet, do not claim actual A2Z PASS. On any 403, malformed policy, timeout, or mismatch STOP and do not retry automatically.

**No repeat:** A2J build/push, A2L scans, A2N/A2O/A2P attachment reads, A2R permission tests, A2U prewrite GETs, A2V validateOnly, A2W create POST, A2X Operation/Service reads, A2Y single service read. No service PATCH, CREATE, DELETE, IAM set, secrets, other three services, Product enablement, production. Step05 ACTIVE; G2/G4/G8, provenance, hosted private health, effective IAM/inherited policy HOLD.

## Command (file must be downloaded to owner Desktop alongside existing pinned A2X)
```bash
printf '%s\n' '1d7f07621d479ef6eab0cf027d9193b30b04e2b6e36a222751aef4d99351de3a  step05-a2z-mediator-iam-ready-readonly.py' | sha256sum -c - && python3 step05-a2z-mediator-iam-ready-readonly.py --a2z-one-mediator-service-and-iam-readonly
```
