# Bajuto Step05 A3C — exact THREE A3B operations, service config, direct IAM read-only reconciliation

**3 December 2026 IST** | branch `security-hardening-review` | Product and Production OFF.

## Owner actual preceding A3B record (immutable, DO NOT REPEAT)
See [A3B owner actual screenshot receipt](OLDX_STEP05_A3B_OWNER_ACTUAL_THREE_CREATE_OPERATIONS_ACCEPTED_2026-12-03.md). Owner's hash-verified A3B runner reported three NEW staging private default-OFF Cloud Run create-only POSTs accepted, NOT completed/Ready; all three markers CONSUMED, root-only per-role operation receipts saved, 0 IAM writes. Server-assigned operations:
- Gateway: `projects/oldx-staging/locations/asia-south1/operations/59fa0939-e882-4250-a9f1-c2809ccee4fb`
- Backend: `projects/oldx-staging/locations/asia-south1/operations/14816a7d-ab2a-484c-8cfc-ff5a0dccfe8e`
- Reader: `projects/oldx-staging/locations/asia-south1/operations/a6dfe94c-c0c2-4129-8fa7-8d9543d4b58f`

## Fresh A3C diagnostic source and offline verification
Separate owner Desktop Python file **`step05-a3c-three-off-operation-config-iam-readonly-once.py`**, SHA-256 **`f04d1dd00efd58f76f93a1ec6df39ed29f4ff0c26e98c5025833a1d39dd31c1d`**, Git blob **`363fa20ecf045efd00c46dd342f5a70ced414a11`**, prepared locally in this ChatGPT conversation. Companion test `test_step05_a3c_three_off_readonly_new.py`, SHA-256 **`aa27366f261f907c6183da0f3024168daf967f5b740ccb4ad45e364c5ba165e5`**, Git blob `4ffd1ade69b61627a43fe20cbb5e682a340870ac`. **Not yet committed as source files to GitHub**; these exact files are supplied as downloadable chat attachments, not falsely claimed remote. Later commit of identical byte content should verify hashes.

- Python compilation: **PASS**.
- Exactly **14/14 NEW isolated local unittest cases PASS**, previous A3B suite NOT repeated.
- Test coverage: 3 exact pins/roles, safe omitted ProtoJSON false values, unsafe explicit IAM disabled and public ingress/Product enabled, SA/image/VPC drift, generation/revision mismatch, in-progress reconciliation, pending vs error vs done operation, wrong operation target, direct public IAM, exact GET-only method and allowlisted URLs, IAM GET shape, forbidden secret mounts/incorrect health startup and distinct root marker. No A3C Cloud calls by assistant, no mutation.
- Script strictly verifies **unmodified owner-executed A3B Desktop file SHA256** `f0ab2e2c17c6acfda167b5fef0aafc70e814082b171b4cc7d4bfd10e9105974a`, the 3 per-role 0600 consumed A3B markers and exact root-only JSON operation receipts (operation name, role, service, project/region, Product/Production OFF). It checks owner root OLDX Ubuntu WSL and the existing native SDK.
- New A3C root-only `/root/.oldx-step05-a3c-three-off-readonly-status-once-20261203` marker is consumed **before owner token or any Google Cloud GET**. Never delete/reset/retry it; a failure may need separately scoped read-only continuation.
- At most **nine exact GETs**, with no automatic polling loops: three op GETs, then **only if done and no error** one exact service GET per role; **only if immutable image, existing SA, private ingress, false Product flag, dedicated VPC/subnet, min0/max1, resource/concurrency/probe and ready generation/revision metadata all PASS**, one exact service-local `:getIamPolicy?options.requestedPolicyVersion=3` GET to reject direct public members. Pending/error: no service GET for that role. Any 403, malformed service, timeout or mismatch => HOLD, NO REPEAT/NO CLOUD WRITES.
- Outputs high-level status and mismatch field names only; no tokens, raw response body, sensitive policy membership or secrets. Root-only 0600 summary saved if normal end. A GET-only policy result is NOT an audit of inherited project/ancestor grants, IAM deny/PAB, effective private invocation, or hosted /healthz.
- If `A3C_RESULT=THREE_PRIVATE_OFF_CONTROL_PLANE_READY_DIRECT_IAM_PASS_WITH_LIMITS`: all three current A2J images and private OFF config/metadata appear Ready with no direct public IAM binding; **not** a trusted provenance, CVE disposition, authenticated hosted HTTP or Product GO. Anything else must remain HOLD.

### One owner root WSL invocation (new A3C; after saving file on Desktop with A3B)
```bash
printf '%s\n' 'f04d1dd00efd58f76f93a1ec6df39ed29f4ff0c26e98c5025833a1d39dd31c1d  step05-a3c-three-off-operation-config-iam-readonly-once.py' | sha256sum -c - && python3 -B step05-a3c-three-off-operation-config-iam-readonly-once.py --a3c-owner-approved-three-new-off-readonly-status-once
```
**Even though this command is GET-only, it is one-shot. If it prints `A3C_STOP` or `HOLD`, DO NOT rerun; save screenshot and inspect receipt/marker before a distinct follow-on.**

## Safeguards maintained
NO further A3B create, A2W create, A2X/A2Y/A2Z, A2J build/push, A2L scan, A2N/A2O/A2P metadata, A2R/A2U/A2V, H2AD9 private Scheduler test. No IAM write, public ingress, host invocation, Docker, Firebase, KMS or Product enablement. Remaining: inherited/effective IAM, authenticated hosted private HTTP, six Invoker edges, nine controller/secret mounts, independent builder provenance and 18 HIGH/12 CVEs, G2/G4/G8 and production HOLD.

Official API: https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.operations/get ; https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/get ; https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/getIamPolicy

**Status:** A3B_OWNER_CREATE_OPERATIONS_3_ACCEPTED_NOT_READY, A3C_LOCAL_NEW_14_PASS, A3C_OWNER_CLOUD_NOT_RUN, STEP05_ACTIVE, PRODUCT_OFF, PRODUCTION_OFF.
