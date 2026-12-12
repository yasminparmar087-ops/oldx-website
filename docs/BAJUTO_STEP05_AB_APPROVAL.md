# Step05 A+B · consolidated change decision for b7522402129

Issue #17 owner preparation approval 7651844815, secondary review 7651803663,
correlation 7651721397, containment source bae930b. Product and Production OFF.
No operational approval, outage or window. This packet replaces the earlier
request for design consent. No diagnostic round remains.

## Choose the smallest enforceable subset

Choose G only if all shared-identity prerequisites below pass. Choose R for
the demonstrated default-database authority unless a qualified reviewer
proves the path already excluded. Choose S only if the application itself
also needs quiescence. Do not combine changes by default. If a required
control is unavailable, reject this run before any outage. There is no
evidenced unaccepted editor binding to delete and no basis to revoke a
service agent or disable a service account.

### G · contain the second Gateway workload

The staging account oldx-c2-private-gateway (contract UID 107238619872767759560)
serves both the protected oldx-c2-gateway-h2ah and one other service. The
protected three revisions, single old 100% pin and template must stay
unchanged. Bind the other service by its private full name and UID, one
revision, latest selector at 100% and exact observed revision. Preserve its
traffic. Replace only scaling mode and manual count with MANUAL and 0.
Use the review-only [field planner](../scripts/step05-task45-containment.py).
Require run.services.update on that service by the approved existing operator
only, existing service/revision and operation readback access, and the
authenticated before ETag. No new grant. Reject if a revision would be created.

This interrupts every caller of the other service. Stop its producers and
retries first. Wait for completion of existing work, zero instances and no
pending/background dispatch. Do not credit G if the workload can resume or
use an independent credential. It retains the same IAM identity. Neither a
revision pin nor an application UID check distinguishes direct Storage
requests by that principal. Bind old protected workloads to reviewed code
and exclude any other way to act as that identity before the activation GET
can be introduced. Preserve its existing KMS, Config/Trust and Reader/Backend
Invoker evidence without adding privileges.

### R · remove exactly the custom Reader database binding

The [offline delta](../scripts/step05-task45-reader-delta.py) matched the
controlled Task44 export. Projection SHA256
`59d6dabc0c11223f7c415362bd504bdd737904ed443a9f98b5016bfa4e97b07f`.
The only proposed IAM deletion on projects/oldx-staging is the entire
single-member binding below. Never delete the role.

| Field | Before | During containment |
|---|---|---|
| Member | serviceAccount:oldx-product-read-staging@oldx-staging.iam.gserviceaccount.com | Absent from this binding |
| Role | projects/oldx-staging/roles/oldxProductReadFirestore | Definition unchanged |
| Condition title | OLDX_Staging_Default_DB_Only | Binding absent |
| Expression | `resource.name == "projects/oldx-staging/databases/(default)"` | Binding absent |
| Description | Only Firestore default database in oldx-staging | Binding absent |

Exact binding SHA256 `8b2aa7d6256bc230286a5a31f28c3c81b2a267e1560d57a019ee6e2de8bc9a2f`.
Retained 19-row set `8480b3571ec45c6cd896f1fc78c1e609146ffedf58a54ef2c20967642dd635bc`
becomes 18 rows `d07e775bc14cf5130e687653a7576f6fe50b82d1f772fde563228d4c08620540`.
These hashes cover sorted binding fingerprints with LF. Never submit the
masked export as a policy. A separately approved existing operator needs
resourcemanager.projects.getIamPolicy and resourcemanager.projects.setIamPolicy.
Use complete private version-3 policy with before ETag. Preserve audit
configuration, conditions, Owners and every unrelated field. Require exact
post-policy equality apart from this deletion and provider ETag.

This removes the binding's datastore.databases.get and datastore.entities
create/get/update authority across all consumers of this account, including
all seven revisions and both tagged endpoints. No effect on protected KMS
Reader. Expect database-dependent requests and Phase B fixtures to fail.
Schedule as downtime. oldxProductReadAuth retains firebaseauth.users.get.
Require no alternate database grant, impersonation, cached transaction,
delegated writer or untrusted prior data. Verify settlement and actual
policy enforcement before population. Withhold restoration until all run
data is settled. Row 2 had no Storage verbs. Preserve its historical proof
and bind the exact subtraction to the revised no-drift comparison. Never
silently replace the original 19-row admission input.

### S · optional service outage in addition to data isolation

If Auth exposure, callbacks or pending processing require stopping customReader,
bind the exact service UID and seven revisions. Replace scaling with MANUAL 0
and traffic with its sole untagged explicit 100% pin in one guarded update.
Remove exactly the two zero-share tags. Store both original targets verbatim.
Use the same Run permissions and controls as G. All three URLs lose service.
[Cloud Run disabling semantics](https://docs.cloud.google.com/run/docs/configuring/services/manual-scaling#disable)
leave tag-only targets active otherwise. S alone cannot remove database rights.

## Mandatory private IAM determination before an outage

A qualified Google Cloud IAM reviewer must return a retained-evidence decision
for each class below identifying subject and UID, effective source binding
and condition, target, permission, last-use bound, evidence digest and
disposition. Use the existing 104 pairs and 286 observations in 7651434888.
Group identical edges only when the evidence applies to each destination.

* Prove no unaccepted run.services.update, create, setIamPolicy, routes.invoke
  or iam.serviceAccounts.actAs path can resume, replace, invoke or attach a
  protected identity. Include tag routing, revisions, artifact writers,
  inherited authority and the operator able to undo containment. Verify exact
  service and principal UIDs. The 13 email matches establish names only.
* Cover Build submission, triggers, overrides and legacy worker, Scheduler,
  Workflows, VM metadata, templates, instance groups, pool/provider changes,
  SDK, Auth, Rules and application writers. Preserve the exact six Invoker
  edges. Check getAccessToken, getOpenIdToken, implicitDelegation, signBlob,
  signJwt, account policy changes and key creation/upload. Missing upload
  observation, zero returned user keys and empty selectors are insufficient.
* For any proven unaccepted selector edge, identify the exact member and
  binding at its actual granting resource. Remove only that member there if
  this removes the authority without collateral loss. Otherwise require a
  separately reviewed narrower replacement or reject. Do not invent an
  editor, modify broad roles or use a local allow removal against an
  inherited grant. Include any actual correction in the same private approval
  before acting. Reconcile its new roster separately from R.
* Establish latest possible issuance after quiescence for every credential
  chain, including refresh, delegation, external exchange, signed URLs,
  outstanding assertions and cached work. Compute the latest terminal expiry
  over all chains, including allowed downstream renewal and clock margin.
  Start no added grants before that time, settled enforcement and verified
  drain. A running protected Gateway with the same UID must itself be trusted
  and bounded. An unknown issuer, unbounded renewal, leaked reusable signing
  authority or unresolved prior data integrity disqualifies containment.
  No token collection or arbitrary fixed waiting period.

**Redesign trigger.** If the shared UID cannot be bounded, exclude this run.
Minimum separate design is a new keyless rehearsal Gateway identity on the
candidate alone with a new pinned UID in four-role/contract.mjs, matching
preflight, renderer and release subjects. Replace the activation GET recipient.
Bind only Config/Trust access, exact Backend and KMS Reader invocation and
required signing on the reviewed key. Prevent the former identity from
accessing new secret material or exercising equivalent signing authority.
If the same key or secret resources cannot separate consumers, require
separate trust material and revised verifier pins. Rebuild affected images
and redo only invalidated acceptance under separate approval. If project
controllers can attach the new account, an identity split is insufficient.
Require an independently administered boundary for selectors and synthetic
data, or cancel. No redesign provisioned or included in this approval.

## Single operational approval envelope and recovery

**Owner decision to sign off only when complete** — Approve only the selected
G/R/S subset and individually proven edge corrections for this run, exact
operator and outage UTC, named dependent owners, authorized readbacks,
before/after/inverse hashes, request limits, recovery owner and hard stop.
Bind private resource names, UIDs, ETags, generations, resolved revisions,
scaling defaults, traffic, baseline policy, reviewer dispositions, credential
deadline, drain verification method and rollback budget. Bind observed
post-write ETags and enforcement receipts to each attempt before advancing.
No alias-only authorization. Missing bindings today include the private
service baselines/ETags, current IAM ETag, effective caller disposition and
credential deadline. No exact mutation request is releasable.

1. Before changes require the complete envelope and sufficient time for
   outage, credential drain, execution and restoration. Freeze unaccepted
   selectors first. Quiesce producers, then G, S, R as selected. Journal
   each exact change and compare settled results. Stop on partial writes,
   unexpected revision, policy mismatch or unknown outcome. Never replay.
2. Require no unaccepted indirect path for all 137 omissions, approved
   authenticated policy/no-drift and safe enforcement evidence. Reuse the
   direct proof. Five writer decisions cover both buckets, conditional role
   creation and Config/Trust additions. Separately approve time-limited
   token-only Publisher membership, Storage apply and inverses, readbacks
   and custody. Seven operational positives remain separate: Publisher
   creates fixture and activation, Backend reads fixture, all four read
   activation. No population before enforcement.
3. Bind generation-match-zero fixture, synthetic media, six release receipts,
   nonces, UTC and digests, actual identities, service facts and numeric
   slots. Separately approve controller signature, Config/Trust additions,
   four private attachments at 0% with old 100%, Backend cursor 1, actual
   OFF checks, observer signature, create-only activation, generation-bound
   lifecycle and hosted checks. Two actors, one synthetic product/photo,
   at most 20 minutes, 20 requests, six sign attempts and 24 status reads.
4. Stop, settle, clean exact generations, restore old OFF, reverse fixture
   then activation policies against attempt ETags, remove only attempt-created
   role and reverse Publisher. Restore R using its post-ETag and exact
   original binding, verify all 19 fingerprints and unchanged unrelated
   fields. Reverse S then G using settled attempt ETags and UIDs, original
   scaling and traffic, exact tags and unchanged latest resolution. Restore
   only approved temporary selector changes last. On partial failure undo
   only known successful steps in reverse. On drift withhold overwrite,
   keep unsafe access closed and escalate to the recovery owner.
5. Verify restoration and dependency health before 2026-12-14T06:22:59Z
   exclusive or earlier applicable deadline. No window selected. Preserve
   five UNKNOWN_INFO, two Base UNATTRIBUTED, common control, G2/G4/G8 and
   separate material approvals. No independent certification inferred.
