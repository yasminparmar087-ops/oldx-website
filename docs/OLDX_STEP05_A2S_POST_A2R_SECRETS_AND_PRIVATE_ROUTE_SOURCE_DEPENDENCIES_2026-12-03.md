# Bajuto Step05 A2S — post-A2R secret-mount and real-code network dependency map

**3 Dec 2026 (IST)** | **SOURCE-ONLY** | **Production OFF**, no IAM/Secret Manager/Cloud Run/Firebase/network or build action.

## Unique progress after A2R: reconcile real runtime source, not rerun prior checks
This source-only review follows [owner A2R five permission-test PASS_WITH_LIMITS](OLDX_STEP05_A2R_OWNER_ACTUAL_FIVE_PERMISSION_READS_PASS_2026-12-03.md). A2R's one-shot marker is CONSUMED; project `run.services.create` projection and **all four named** runtime `iam.serviceAccounts.actAs` projections RETURNED, but no existing-service effective IAM/Invoker proof and no hosted service was created. Do **not** redo A2J/A2L, A2N/A2O/A2P, A2R, dedicated VPC/PGA or previous Cloud Run Service Agent role reads.

The new value in A2S is cross-checking proposed [four-role manifest](../deployment/four-role/manifest.json) against the actual [runtime bootstrap](../functions/staging-marketplace/four-role/bootstrap.mjs), [Firebase bindings](../functions/staging-marketplace/four-role/firebase-native.mjs), [metadata OAuth](../functions/staging-marketplace/four-role/metadata-oauth.mjs), and [KMS transport](../functions/staging-marketplace/four-role/kms-transport.mjs), not asserting remote readiness.

## 1. Secret & source custody, exact read paths and blocker
The source expects `OLDX_H2AH_ENABLED=false` by default and returns OFF before any secret/network read. Enabled runtime is **not currently approved**. When enabled (future distinct approval), `bootstrapFourRole()` reads:
- **Four mounts, one per role**: `/run/oldx/config/runtime.json`, JSON bounded at 131072 bytes. This must be signed by independent controller and bind source, OCI digests, policy/release, URI/revision/roles; [example](../deployment/four-role/runtime-config.example.json) still contains NONEXECUTABLE placeholders.
- **Four mounts, one per role**: `/run/oldx/trust/controller-spki.sha256`, public trust anchor bounded at 80 bytes. Needs separately governed controller/public-key origin; the existing KMS request-signing key is NOT an independent controller or builder attestation.
- **Backend only**: `/run/oldx/cursor/cursor-key`, 32-byte cursor key expected by runtime (do not store its value in GitHub).

Exactly **9 source-planned mounts**, which do not establish that any Google Secret Manager resource exists. Deployment manifest currently uses `UNKNOWN_APPROVED_RUNTIME_CONFIG_SECRET`, `UNKNOWN_APPROVED_CONFIG_VERSION_NUMBER`, `UNKNOWN_INDEPENDENT_CONTROLLER_TRUST_SECRET`, `UNKNOWN_APPROVED_TRUST_VERSION_NUMBER`, `UNKNOWN_EXISTING_OR_SEPARATELY_APPROVED_CURSOR_SECRET`, `UNKNOWN_APPROVED_CURSOR_VERSION_NUMBER`. **No IDs or numeric versions verified; do not invent, `latest`-mount, share secret values, create or assign access without exact approval.**

`bootstrapFourRole()` also reads packaged `deployment/four-role/source-provenance.json` and rejects any role if the source revision/role/K_REVISION and all source digests are not correct. The tracked [source-provenance file](../deployment/four-role/source-provenance.json) still has `role=UNKNOWN_UNBUILT`, `sourceRevision=null`. This must be fixed through a properly attested build candidate, **not edited in the existing published A2J digests**. A signed `runtime.json` alone cannot close this packaged provenance gap. Always keep old A2J digests frozen.

## 2. Actual source-level network destinations — not assumed reachable
| From / role | Source-derived required target | Method / restriction | Dependency still to prove later |
| --- | --- | --- | --- |
| All four enabled roles | `metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/{email,token,identity}` | Allowed `GET` only, restricted metadata response validation | Hosted attached identity & metadata access; this is a metadata server endpoint, do not equate with public Internet/NAT |
| All four roles as needed | `https://www.googleapis.com/oauth2/v3/certs` | Hardcoded `GET` only in bootstrap | DNS/private Google API reachability through approved egress; do not assume PGA alone suffices for every name |
| Gateway and Reader | `https://cloudkms.googleapis.com/v1/` with the existing pinned H2S key version and allowed sign/read operations | Gateway sign POST only; Reader key GET only | Effective KMS IAM, endpoint reachability and correct approved key version; H2AG KMS grants from old proof must not be repeated |
| Mediator, Backend | Firebase Admin Auth through native SDK | Native Google transport | Google API DNS/egress, runtime identity; never replace with service-account key |
| Backend only | Firestore `(default)` and approved single Firebase Storage derivative via native client | Firestore REST preference; Storage generation-bound read | Existing data/rules authorization and Google endpoint reachability; no new bucket/provider migration |
| Each caller of six directed role edges | Another role's **signed runtime-config `origin`**, not a presently known URI | `POST` only, `fetchPrivate` allowlist; per-target identity + Invoker | Four actual private `run.app` origins/revisions, six exact Invoker edges and private ingress route still UNKNOWN |

**Deployment network** remains dedicated `oldx-c2-staging-private-vpc` / `oldx-c2-staging-asia-south1`, `10.80.72.0/24`, Private Google Access TRUE, Cloud Run `internal` ingress and `all-traffic` Direct VPC egress. This prior VPC/PGA verification must **not be repeated**. No VPC route/DNS/egress health has been demonstrated from the four **not-yet-deployed** current A2J services. Do not add public ingress or assume Cloud NAT/PSC exists.

## 3. Next minimal new proof and sequencing
1. **Do not rerun A2R.** Record PASS_WITH_LIMITS subgate, leave new four-role deploy manifest `executionAllowed:false`.
2. **Metadata-only secret inventory is distinct from A2R**: if the owner approves, perform exact read-only inventory of Secret Manager **resource metadata only**, not secret payload/version contents, for the 3 proposed secret *purposes* (config, controller SPKI, backend cursor) and all relevant numeric versions; because exact secret IDs are currently UNKNOWN, first source/owner-custody discovery is needed. Do not guess resource names or run broad project secret listings without a specific scoped decision.
3. **Independent build provenance remains a hard gate**: A2J was owner-local Docker `push` and A2N/A2O/A2P did not verify provenance. A new trusted builder `images` output needs separate approval and likely new digests/changed-scope security review. Do not sign old images retroactively as original independent provenance.
4. Once secret IDs/versions, controller custody and builder disposition are explicit, separately authorize **hosted DEFAULT-OFF deployment**, correct service origins, and *then* six directed IAM invoker and private egress tests in a controlled limited session. Enabled two-actor acceptance remains a further separate stage; never move to production from A2R alone.

**Status:** `A2S_SOURCE_ONLY_DEPENDENCY_MAP_READY`; `A2R_OWNER_RUN_COMPLETE_NO_REPEAT`; runtime secret numeric versions **UNKNOWN**; source-provenance packaged placeholder **UNRESOLVED**; private network/hosted **NOT VERIFIED**; Step05 ACTIVE, G2/G4/G8/security/provenance/hosted HOLD, Production OFF.
