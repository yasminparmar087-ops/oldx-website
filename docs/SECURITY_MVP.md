# Bajuto Step05 · single phased owner packet

**Plan and cost limits approved. No operational write consent. Product and Production OFF.** Target `bajuto-step05-synth` / `888378486197`, Mumbai `asia-south1`. [Owner checkpoint 7667051666](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7667051666) records ACTIVE, no parent reported, billing disabled/unlinked, one direct Owner matching the active account and the enabled-service baseline. Preserve those results. They do not establish emptiness, account recovery or effective isolation. [Source 934fd40](https://github.com/yasminparmar087-ops/oldx-website/commit/934fd4044047c417926731fb362c99b6419aadec) remains the implementation baseline. No legacy changes, repeat outage or reopening of `b7522402129`.

## One private owner record

Yasmin Parmar approved [the six-phase plan](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7667158763) and retains administration, spending, stop and recovery. USD 15 total planning ceiling, USD 12 manual stop, USD 3 recovery reserve across both windows. No assumption of independent custody. No blanket acceptance of findings.

Owner verified INR 28,326 remaining Free Trial credit, expiry 10 February 2027. No paid upgrade. Keep the USD limits on gross estimated usage before credits. Bind conservative account-currency equivalents using the applicable billing conversion before consent. Stop if unavailable. Finish recovery before 9 February UTC to leave a margin.

Run once from this reviewed checkout in the signed-in owner's private native WSL terminal. Confirm the displayed account against the retained sole Owner, enter only the selected trial billing ID privately and attest tested recovery coverage and unchanged exclusive use only if true. No login, credential export, account listing or project inventory. Keep the private file local. Share only the final REVIEW_ONLY line.

```bash
( set -eu; sdk=${BAJUTO_SDK:-"$HOME/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk"}; f=scripts/step05-mvp-owner-record.py; printf '%s  %s\n' 124100ec0b8f67a2c2bcbcd7110877b621e118160c8530b758b9eac1b9399016 "$f" | sha256sum -c -; "$sdk/platform/bundledpythonunix/bin/python3" -IB "$f" "$sdk" )
```

The command prepares UTC proposals T (two to three hours ahead) and R (five days later), local hashes and a paired link/unlink proposal. Review readiness never authorizes execution. Four remote reads cover the selected account's open state, account and project [billing permissions](https://docs.cloud.google.com/billing/docs/how-to/modify-project) including rollback and budget authority, and the pinned source manifest HEAD. Failed checks stay unresolved. Reuse successful receipts.

* **Owner, recovery and isolation** — bind checkpoint 7667051666 to the confirmed active owner. Require working recovery from the first attempt and no other use or delegated control. Attestation covers continuity only. Verify actual selectors and new service agents as introduced, before dependent access.
* **Billing** — before link require the reviewed trial, exact account, permissions, alert plan and concurrent recovery consent. Verify the target still has no link immediately before writing. On failure stop immediately, reconcile uncertain results and undo only a confirmed attempt link. Verify alert routing before phase 2.
* **Base** — require source access at the pinned digest. A HEAD response cannot prove blob transfer. Before phase 4 copy require reviewed [digest-preserving tooling](https://docs.cloud.google.com/artifact-registry/docs/docker/copy-images), destination upload authority and original custody evidence. Verify target manifest and blobs before building. No legacy grants.
* **Runner** — review the bound client design and issuer feasibility before spending. Verify subnet and Private Google Access in phase 3. Before phase 5 require reviewed image, source, actual client UID, private paths for positive and denial probes, Firebase actor token, distinct configuration-bound assertion and untagged Mediator audience. Use an eligible runner or separately approve one Cloud Run Job, one task, zero retries, 1 CPU, 512 MiB, 1,200 seconds maximum, Direct VPC all-traffic. No public ingress, default identity or impersonation.

### Bound consent and proposed UTC windows

| Phase | Relative window, exclusive end | Authorized scope only after specific consent |
|---|---|---|
| 1 | T to T+30 min | One billing link and project alerts USD 6/12. Inverse removes attempt alerts and unlinks after settlement. |
| 2 | T+30 to T+90 min | Eight listed nonconditional API additions and six empty keyless runtime/client/publisher accounts. No builder, explicit role grants, optional APIs or policy writes. |
| 3 | T+90 to T+180 min | One custom VPC/subnet (`oldx-c2-staging-private-vpc`, `oldx-c2-staging-asia-south1`, proposed `10.46.0.0/26` subject to capacity and collision checks), empty stores and the phase 3 resources below. No users, object population, secret versions or signing. |
| Setup recovery | T through T+240 min | Stop earlier on ambiguity. Undo only attempt-owned unused resources in reverse. Preserve dependencies and baseline APIs. Quarantine non-reversible Auth/database state. Account for KMS version retention and residual cost before authorizing creation. |
| 4 | R to R+180 min | Release dependencies, builder, exact grants, custody, base transfer, one build and private attachments. No automatic execution. |
| 5 | R+180 to R+200 min | One separately bound signed acceptance window, shortened on delay. |
| 6 | Immediately on failure or finish, by R+300 min | Mandatory settlement, restoration, cleanup and cost reconciliation. |

R must follow setup recovery. No automatic rollover. Before retaining billable resources between windows bind standby costs and stop coverage, otherwise recover at T. Before each mutation batch append the exact ordered requests, private before receipts, expected effects, inverse templates and hashes to the same record. Owner consent must identify project, document and record hashes, phases, actor, UTC bounds, costs and recovery. Bind returned UIDs, ETags and generations to the inverse before advancing. Preserve each revision of the record. Never infer consent from a generated file. On mismatch, new dependency, excess cost, missing evidence or unknown result stop the affected phase. No retry or destructive default. Independent trust custody remains mandatory.

## Execute in order after approval

**1 · Authority and billing.** Confirm only missing target facts from retained evidence first. Require a synthetic-only data boundary, no uncontrolled IAM or build selectors, credential renewal, federation, delegated callers or legacy access. Check only affected new resources thereafter. Link the named account to this project only. Set project alerts and a manual stop at USD 12 or earlier if forecast plus cleanup could exceed USD 15. [Budgets do not cap charges](https://docs.cloud.google.com/billing/docs/how-to/budgets). No unattended operation. Apply the staged runner and base gates above. No fifth serving role. Pilot estimate USD 5–15, subject to rates, retention and billing lag. If a guaranteed cap is required, do not link.

**2 · Enable minimum dependencies and bind identities.** Compare to the recorded list without repeating it. Enable missing services only, each with suffix `.googleapis.com`:

- Control and network — `cloudresourcemanager`, `iam`, `compute`, `run`. Add `iamcredentials` only for an explicitly bound short-lived issuer.
- Data and custody — `identitytoolkit`, `firestore`, `secretmanager`, `cloudkms`. Use [Identity Platform initialization](https://docs.cloud.google.com/identity-platform/docs/reference/rest/v2/projects.identityPlatform/initializeAuth) for Firebase-compatible synthetic authentication. Avoid blanket [Firebase onboarding](https://firebase.google.com/docs/projects/use-firebase-with-existing-cloud-project) and its extra accounts. Require closed client access and deny-by-default rules before population. If a rules release is needed, include `firebaserules` and its exact reviewed ruleset.
- Release only — `artifactregistry`, `cloudbuild`. Storage, logging, monitoring and Service Usage are already listed. No unrelated enablement or disablement. Record automatic service-agent and default-role changes. Stop on unbounded access or unapproved dependencies.

Use account suffix `@bajuto-step05-synth.iam.gserviceaccount.com`. Bind one UID per name. Reuse eligible target-only identities first, otherwise create only approved missing keyless accounts. No shared principals, downloaded keys, default builder or broad Editor grants.

| Identity | Required capability |
|---|---|
| oldx-c2-web-mediator | Firebase revocation lookup, invoke Gateway and Backend |
| oldx-c2-private-gateway | Invoke Backend and Reader, KMS useToSign only |
| oldx-c2-kms-reader | Invoke Backend, KMS version get and viewPublicKey |
| oldx-c2-product-backend | Invoke Reader, verify Firebase revocation, default database transactions and bounded entity access, cursor and fixture read |
| oldx-step05-v2-client | Invoke Mediator only from the private acceptance runner |
| oldx-step05-v2-publisher | Create only the two exact objects, no read/list/overwrite |
| bajuto-step05-build | One reviewed build, exact source/base read, target registry writes and build logs only |

All four runtimes read Config, Trust and the exact activation object. Scope Invoker to destination services. Bind Firebase `firebaseauth.users.get` only where revocation checks execute, Backend database get and entity get/list/create/update/delete to the isolated default database only. Separate maintenance/cleanup rights. Restrict actAs, deployment, source edits, token issuance and policy changes to the reviewed operator and necessary bounded agents. No blanket service-agent exemption.

**3 · Private configuration.** Use one dedicated VPC/subnet with Direct VPC all-traffic and Private Google Access, internal ingress, no public fallback. Firestore Native `(default)`, two synthetic Auth users only, one product and approved WebP. Two uniform private buckets with public access prevention, `bajuto-step05-synth-step05-{v2,fixtures}-888378486197`. New random exact paths per run. One software RSA signing key `oldx-c2-h2-signing/oldx-c2-attestation-rs256`, version 1, separate Reader verification. Three Mumbai-replicated secrets `oldx-step05-v2-{config,trust,cursor}`, numeric mounts only. Keep Config/Trust empty until release approval. Backend-only 32-byte cursor. Bind distinct controller, observer and lifecycle keys, custody and recovery. No legacy material.

**4 · One release (G2).** Feed verified six UIDs, target identifiers, KMS SPKI, fresh run and paths to [prepareMvp](../scripts/step05-mvp.mjs). It returns disabled in-memory sources, not a build request. Reuse base `sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3` by verified digest-preserving transfer to target repository `bajuto-step05-synth-images` using approved custody, without legacy runtime access. No base rebuild. Before submission bind [packaging](../scripts/step05-four-role-packaging.mjs) to that target URI and projected files, regenerate provenance and replace the historical build request. Reject old registry, identity or project pins. One E2_STANDARD_2 linux/amd64 batch, 80 minutes maximum, four changed roles because all validate the project. Verify changed digests, independent provenance, SBOM, necessary fresh scans and enabled-risk decision. Deploy private OFF baselines `oldx-c2-{mediator,gateway,backend,kms-reader}-h2ah`, min 0/max 1 per role, concurrency 1, `/health`. Preserve exact OFF revisions at 100%, candidates 0%.

**5 · Isolation and hosted acceptance (G4).** Bind authenticated projected and readback receipts to [compareAccess](../scripts/step05-mvp.mjs). Require complete equality of 26 effective workload rights (7 exact Storage, 7 Invoker, 9 secret, 3 KMS). Include inherited access, full object complements, roles, conditions, aliases and indirect reachability. Check Auth, database, administration and agent controls separately. Unknowns, extras or drift stop population. Receipt hashes alone confer no proof.

Bind fixture generation with create-if-absent, release digests, approval nonces, numeric Config/Trust and actual candidate facts. Separately gated controller signature, observer proof, create-only activation and generation-bound lifecycle signature. Require an authenticated private runner with a reachable internal route, distinct client assertion and audience. No operator impersonation shortcut. Require the actual probe identity and private harness for each provider denial. The client cannot stand in for other subjects. [Hosted evidence checks](../tests/integration/step05-mvp.test.mjs) require seven Storage positives and seven explicit denials including list, sibling, wrong reader and safe create probe. No timeout or 404 credit. Bind probe callers and safe generation-zero cleanup before execution.

One 20-minute window, 20 requests, six signing attempts, 24 status reads maximum. Seller save/publish, buyer list/detail, seller edit/withdraw. Verify durable state, minimized buyer data and media. Check guest, revoked token, cross-owner, wrong role, malformed input, replay, quota and stop behavior with unchanged state on denial. No real data. Preserve V3.8 and Admin V1.2.

**6 · Mandatory recovery (G8).** On failure or completion stop dispatch, settle pending work, restore pinned OFF traffic and remove candidate routes. Delete only attempt-owned generations, synthetic records and users. Reverse temporary IAM against post-write ETags, retire pilot secrets and access, stop chargeable workloads and account for retained storage, keys and logs. Remove only approved attempt-created resources after evidence preservation. Restore billing to unlinked after safe settlement. No project deletion. On ambiguity freeze further writes and reconcile the exact attempt. Verify recovery, costs and redacted audit receipts in Issue #17 before acceptance. No automatic retries or production activation. Estimate 4–7 engineering days after authority is available. Defer nonessential fleet hardening. Preserve the prior run’s 137 open negatives and seven unverified positives as historical evidence only.

## 19 December 2026 · candidate integration HOLD

Resume from [Issue #17 checkpoint 7808484029](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7808484029) on `step05-v2-base-hosted-validation`. The four completed private OFF deployments remain the rollback baselines. Billing was last verified unlinked. No current Cloud state has been read. The prior runtime decision expired at 2026-12-17 06:25:18 UTC. Product and Production stay OFF.

### First owner action

Run the following once from this reviewed checkout on the owner machine that holds the original Step05 review directory. No credentials or private input should be copied into GitHub or chat.

```sh
python3 scripts/step05-mvp-candidate-iam.py --review
```

This offline command authenticates the retained packet and completed OFF receipt against their pins, checks the archived binding, bootstrap and listener sources against the retained archive and per-role provenance hashes, and compares the required 26 rights. It prints only a summary and intentionally exits nonzero on HOLD. An unavailable journal or mismatched pin gives no conclusion about deployed behavior. Preserve the original archive. Do not rerun builds or deployments to obtain this evidence.

### Decision that changes image reuse

At source checkpoint `6fb9de14a341cee1100cb1b5cb2e5339dc297d87`, the Gateway and Mediator ready objects omit `routeOrigin`. The listener caches a ready object before dereferencing that missing field. The first tagged POST can fail and the warm host guard can be skipped. The source now binds both origins and rejects an incomplete ready object before caching it. The Backend also waits for Reader, which must call the Backend ledger to reserve a status read. The candidate request allows two concurrent Backend requests on the same single instance. The OFF template remains at one.

If the archive confirms the omission, keep all four existing services, images and pinned OFF revisions for rollback. The minimum decision under the current shared source contract is whether to authorize **one coherent corrected candidate release**. Each role compares its embedded source revision with the same signed declaration, and the listener is shared. A replacement must bind exact new subjects to provenance, changed-image security evidence and recovery before use. Never relabel the old source revision, modify the running images, bypass host validation or replay the original build. If the archive differs, reconcile the actual source before requesting a replacement.

### One owner decision batch

* Bind the actual release disposition, target, UIDs, custody and recovery, approved source, operator, private nonce, exact requests, UTC bounds and separate forward and inverse decisions. Include any required release work explicitly. Preserve existing G2 evidence where unchanged.
* Approve only the necessary authenticated reads, budget and trial reconciliation, guarded billing link and unlink, alerts and monitoring, IAM deltas and role definitions with inverses, DNS trust checks, and private Job lifecycle. Stop at or before USD 12 including forecast and reserve USD 3 under the USD 15 ceiling.
* Bind the three signing contexts, numeric secret versions and retirement, synthetic users, fixture and activation generations, candidate tags and rollback, the separately authorized private journey, and G8 settlement. Retain the ledger tombstone. No production, public activation or unrelated authority.

### Implementation and test boundary

The Python `candidate_batch` sequence combines the IAM compiler, projected and effective access comparison, DNS/VPC checks, guarded attachment, observer readbacks, Job results, independent Storage metadata, tag removal, policy inverses and settlement checks. The JS helpers assemble and verify signed inputs and exercise the authenticated 15-request sequence. Private credentials and proofs must never be written to Job arguments, logs or GitHub.

**The operational command is unavailable.** Only the offline review is exposed. The owner boundary still needs the authenticated release and operational scope, actual cost monitoring, independent effective access and custody evidence, isolated signers, private client sessions and independent business state observations. Hosted client dispatch, candidate revision retirement, synthetic user and document cleanup, signer revocation and final provider settlement remain unverified. No live owner adapter is installed. Before dispatch, bind actual approved digests and versions, verify the full control closure and current DNS trust, and demonstrate authenticated provider evidence for the data checks. A 409 after completion cannot alone prove the quota or stop control. Pending or ambiguous operations must be reconciled before any dependent cleanup. Confirm actual G8 cleanup, effective revocation, OFF traffic, billing unlink and delayed gross before closing.

Focused local results cover both tagged listener cases, the Backend concurrency change, signed configuration through stop verification, four caller/probe cases, successful Job lifecycle and pending cancellation with replacement rejection, retained archive checking, independent metadata errors, four-service attachment and guarded tag removal, and recovery of all 11 simulated IAM policies on inconclusive access. No live acceptance, provider settlement, new build, scan or deployment ran.

### 19 December integration update

The batch now calls the existing budget recipient and alert checks around the scoped billing link, reconciles the eight role definitions, creates only approved missing custom roles and guards their retirement with the returned ETags. The original session handles temporary DNS restoration and guarded billing unlink. The original OFF runner remains closed.

The Python batch calls the JavaScript signing helper through private pipes. It derives facts from the admitted target, revisions and image pins. The owner signing contexts supply signatures only. Publication supports the previously provisioned empty Mumbai Config, Trust and cursor secrets. It requires an exact empty preimage and version 1 for each, sends a checksum and records metadata without payload bytes. Unexpected versions, a lost response or changed ETag require reconciliation. Do not clear existing versions to fit this path.

The recovery path now handles a settled Job with missing result logs, an identified pending execution, and the two recorded Publisher generations. Unresolved ownership, active work or missing independent evidence keeps recovery on HOLD. The permanent ledger remains untouched. No output of this source sequence constitutes final acceptance.

Seven focused local tests passed across the signing exchange and guarded secret retirement, ambiguous publication, exact role retirement, generation-bound deletion after a lost response, missing Job logs, pending cancellation and the IAM rollback after an inconclusive effective readback. Tests used temporary keys and simulated provider responses. No Cloud activity occurred. The next owner command remains the single offline review above. The review environment lacks the original private journal and returned `CHECKPOINT_HASH_SELECTION`.

### 19 December owner review and consolidated repair decision

This supersedes the review command and any four-image rebuild proposal above. Do not replay the review. The owner reported the following at c69f1c7dfc7712cdc9372a30e6d45dd50b6560c2.

```json
{"status":"HOLD","historicalOff":4,"policies":11,"effectiveRequired":26,"missingTaggedOrigin":["mediator","gateway"],"freshAuthorityRequired":true,"cloudCalls":0,"executionAllowed":false}
```

Both packaged bindings discard the signed routeOrigin. The listener caches the runtime before parsing the host. The first request can fail with 503 and a warm request can skip the conditional host check. Neither DNS nor configuration restores a discarded field. Use the corrected bindings for Mediator and Gateway only. Retain Reader and Backend by digest. The signed release commits to the original identity receipt and the role-specific source revisions. Keep the original source declaration for the unchanged pair and verify the repair revision against the new pair's embedded provenance.

**One owner decision packet, pending.** Use the pinned Issue #17 command with Node v24.22.3. The offline --prepare-repair operation writes a private approval file, recipe and archive under /root/step05-route-REV. Keep these private. Bind the packet hash, operator, account, approved start, dispatch interval and recovery deadline in fresh owner authority. Preserve the immutable request. All seven decisions below are pending together. Restrict execution to bajuto-step05-synth in asia-south1. Product and Production stay OFF.

1. Verify current ownership, cost and resource state against the four OFF pins, retained evidence and journal before mutation. Verify alert delivery at USD 6 and 12 before scoped billing. Stop before USD 12 with USD 3 reserved for recovery and USD 15 total ceiling.
2. Permit one two-image build only after reconciling existing objects, tags, builds and builder access. Use the pinned base, exact builder and recipe, create-only source generation and verified readback. Restore temporary builder access and state. Reconcile lost responses without retry. Never invoke the expired four-role runner.
3. Admit only the two reviewed digest subjects after G2 verifies provider provenance, source generation, recipe and changed-image security evidence. Preserve existing Reader and Backend evidence.
4. Apply only necessary ETag-guarded deltas on the 11 named policies. Verify all 26 effective permissions independently plus retained control requirements and seven positive and seven denied storage cases. Verify private DNS, OIDC audience and tag trust. Stop on unresolved access or drift.
5. Verify signer custody, exact secret versions, immutable fixture and signed activation. Bind the four candidate revisions to their approved images. Keep OFF traffic at 100 percent with private candidate tags at zero percent. Preserve the Backend callback concurrency setting.
6. Permit one authenticated private Job with two synthetic users, one product and one photo. Run the six journey cases, eight negatives and stop check with independent state evidence. Plan 15 requests within 20 requests and 20 minutes, six signing attempts and 24 status reads. Verify quota and stop independently.
7. Stop and reconcile in-flight work before cleanup. Verify G8 retirement of owned tags, candidates, temporary grants, roles, signer access, secret versions, test data, users and Job. Preserve the permanent ledger. Restore DNS and OFF pins, confirm effective revocation, billing unlink and delayed gross settlement. Any ambiguity keeps HOLD.

Three focused checks passed for two-role packaging and revision drift, packet scope and subject selection, and recovery after inconclusive effective access. No owner evidence was available here to execute the new packet preparation. Live submission and dispatch still require authenticated owner integrations for build, cost, custody, sessions, independent observations and recovery. The preparation command cannot authorize or execute them. Step05 remains open.
