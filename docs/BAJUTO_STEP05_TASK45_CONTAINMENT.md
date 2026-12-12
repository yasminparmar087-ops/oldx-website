# Step05 · decision for b7522402129 after Issue #17 checkpoint 7651721397

**Select reversible suspension of at most two non-rehearsal services if private
review cannot exclude their callers. No execution approved.** This supersedes
the pending correlation step in [Task45](BAJUTO_STEP05_TASK45.md). Preserve all
existing receipts, including the exact 13 email matches, alternateMediator
without a returned key, 12 system keys, and the verified four old 100% routes.
No further correlation or discovery. Email equality leaves UID continuity open.

## Why this is the minimum conditional change

The activation Object equality in scripts/step05-storage-iam-owner.py selects
the shared Gateway principal. Both services would gain the same object GET.
The four-role contract pins email and UID. Protocol assertions, ledger checks
and signed activation constrain application requests but cannot distinguish
which of two workloads uses the same identity for a direct Storage call.
Changing latest to a revision pin leaves this unchanged. The seven-revision
customReader is distinct from KMS Reader. Its database-scoped role permits
datastore.databases.get and datastore.entities.get/create/update on (default).
It has no modeled Storage grant. Its application can influence data used by
Backend unless a qualified reviewer excludes access to the rehearsal records.
Removing two tags alone still leaves its main route.

First exclude each path using existing immutable workload, caller, data and
selector controls below. Omit suspension for a service only on affirmative
proof covering every revision and background work. Otherwise, subject to
separate outage consent, suspend that service before granting anything.
Do not change the four protected services, identities, KMS policy, secret
access, images, runtime contract, buckets or service-agent roles for this
containment. A new Gateway identity would invalidate the UID contract and
require new downstream Invoker, signing, secret, image and release evidence.

## Exact private configuration intent

| Retained selector | Run v2 fields to change | Invariants |
|---|---|---|
| otherGateway, sole nonprotected service on oldx-c2-private-gateway, one revision | scaling.scalingMode MANUAL and scaling.manualInstanceCount 0 | Preserve untagged latest 100%, actual revision and template. Reject any tag or new revision. |
| customReader, sole service on oldx-product-read-staging, seven revisions | Same scaling change and replace traffic with the unchanged untagged explicit 100% entry only | Remove exactly two tagged zero-share entries. Preserve all seven revisions. No request may reach either tag or the main route. |

[Cloud Run disabling semantics](https://docs.cloud.google.com/run/docs/configuring/services/manual-scaling#disable)
allow in-flight requests to finish and exempt tag-only revisions. Require both
changes on customReader in one guarded service update. Assume no atomic
transition across services. Keep all rehearsal grants absent throughout
transition. Allow for downtime, pending calls, retries and scheduled work.
Reject if other workloads depend on uninterrupted availability.

[Offline field planner](../scripts/step05-task45-containment.py) emits only
review diffs. No request adapter. Bind both full names, region, UIDs, before
ETags, generations, templates, latest-created and resolved revisions, exact
traffic/status including tags, scaling defaults and caller policy hashes in
the private approval. Public aliases supply no resource authority. Require
explicit comparable scaling records and reviewed field normalization for
omitted API defaults. Stop on ambiguous input, unsupported region, drift,
reconciling service or unrepresentable inverse. Preserve unrelated fields.
Only the separately approved operator needs run.services.update on selected
services and existing run.services.get, run.revisions.get and operation
readback access. No grant assumed. Reject any change requiring a template
update, new revision, wider rights or IAM change.

## Qualified private IAM decision required before scheduling

Have a Google Cloud IAM reviewer with Cloud Run, Build and service-account
delegation expertise adjudicate the following from **retained private evidence**.
One signed-off disposition per caller → control → identity → destination,
including inherited and conditional authority, actual principal UID, applicable
deny/boundary, evidence reference, expiry and whether excluded, already within
enumerated consent, or unresolved. No new probes. An unresolved row blocks
the grant, even with both services suspended.

1. Bind service UID, account UID and approved revision/code for all four
   protected services including their old active revisions sharing candidate
   identities. Bound run.routes.invoke, run.services.update/setIamPolicy,
   service creation, traffic, tags, scaling, code and iam.serviceAccounts.actAs.
   Exclude any unaccepted caller able to resume, substitute, attach or drive
   a protected workload. Include retained Gateway → Backend/Reader Invoker,
   KMS signing and Config/Trust access. Keep Backend cursor exclusive.
2. For each suspended service require settled manual zero, no tag route,
   no remaining instance, pending request, asynchronous work or reusable
   credential. Establish last possible issuance plus maximum actual token,
   delegated session and signed-artifact lifetime including clock margin.
   A token issued before suspension may acquire new access later. If lifetime
   or independent renewal is unbounded, suspension cannot isolate it.
   Require prior data integrity and exclusion of other writers, including
   SDK, Auth, Rules and indirect application paths. Suspension cannot undo
   an earlier write. No generic timeout or assumed expiry.
3. Resolve all 286 retained observations by equivalence class from 7651434888.
   Include direct cloudbuild.builds.create and execution overrides, legacy
   worker, Scheduler/Workflow create/update, Compute attachment/metadata,
   pools/provider administration, policy and key administrators, token,
   OpenID, signing and implicit delegation to privileged destinations.
   Zero inventory and missing key upload result do not exclude control.
   If a real unaccepted edge exists, require a separate exact source binding
   correction or reject this run. No blanket revocation. Existing Owner
   disposition does not extend to new callers.
4. Record why each of 137 direct omissions survives indirect reachability
   and policy drift under 7651185070. Reuse 7651254414 rather than replay.
   Service suspension does not revoke principal permissions. A required
   principal-level denial cannot be replaced by unavailable HTTP endpoints.

## Focused acceptance and rollback

Offline synthetic checks covered both forward and inverse field sets and
rejection of ETag and template drift. No provider validation. Future approved
acceptance requires matching before/after UIDs and unchanged templates,
revision sets, generation reconciliation, zero effective serving capacity,
absence of tag routes, bounded drain and unchanged protected old pins.
No new diagnostics authorized. Require independent enforcement evidence
under the existing operational gates. If unavailable, do not enter the window.

Record per-service before and settled after receipts. Suspend otherGateway
then customReader if both needed. On partial failure admit nothing, reconcile
only attempt-owned changes. Never retry an ambiguous write. Before restoring
either service stop dispatch, settle, remove attempt data and grants, confirm
OFF and no residual credential or data exposure. Reverse in opposite order
using exact post-write ETag and UID. Restore exact scaling including original
mode/defaults and both original tag entries and revisions for customReader.
For otherGateway verify latest still resolves to the original revision before
restoring scaling. Verify original effective routing and availability.
On drift freeze restoration for owner reconciliation. Never overwrite a
concurrent edit. Reserve outage and cleanup time outside the run budget.

## Consolidated owner decisions

1. **Decision requested now** — Approve retained-evidence qualified review
   for b7522402129 and the conditional suspension design only. No outage,
   mutation, read, signing or window. Reject the rehearsal if any mandatory
   path cannot be bounded before cutoff.
2. **Separate containment approval, unavailable until bound** — Identify
   the proven necessary subset above, exact private before/diff/inverse
   digests, operator, affected consumers, downtime UTC, credential horizon,
   drain, stop and rollback owner. Authorize only those guarded updates and
   restoration. No live request can be approved from aliases alone.
3. **Separate admission and execution decisions** — Apply the ordered
   [operational checklist](BAJUTO_STEP05_TASK45.md#separate-operational-decisions-in-order)
   unchanged after containment acceptance. Require authenticated no-drift,
   five writers, token-only Publisher and two bucket inverses, seven positive
   operations only in their phases, fixture generation, six release receipts,
   controller and Config/Trust, four 0% attachments, observer, activation,
   lifecycle and hosted evidence. No signing or execution bundled here.
4. One synthetic product/photo, two actors, 20 minutes maximum, 20 requests,
   six sign attempts, 24 status reads. Include suspension recovery in the
   cleanup deadline before 2026-12-14T06:22:59Z exclusive or earlier cutoff.
   Preserve five UNKNOWN_INFO, two Base UNATTRIBUTED, common control,
   G2/G4/G8 and all independent approvals. Product and Production OFF.
