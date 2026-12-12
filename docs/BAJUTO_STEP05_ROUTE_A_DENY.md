# Step05 · Route A plus IAM Deny · review-only change packet

Checkpoint 7652158239. **Stop this lane. Reject b7522402129.** The policy
cannot separate an existing credential of the shared Gateway from the
intended activation reader. The service-agent exception also leaves a
mediated path unless its upstream selectors are separately controlled.
Do not apply this template, begin a cutover or schedule an outage.

[Eight IAM v2 rule templates](BAJUTO_STEP05_ROUTE_A_DENY.json) ·
[offline projection](../scripts/step05-route-a-deny.py) ·
[focused checks](../scripts/step05-route-a-deny.test.py).
The wrapper is deliberately invalid as an API request. No live identifiers
are invented. Replace angle-bracket fields only in a separately approved
private revision. No automatic expansion to a different run.

## Target set and rule effects

One project attachment at cloudresourcemanager.googleapis.com/projects/38472235077,
kind denypolicies. One project-parented key step05-boundary, four values
and 14 direct bindings. Use permanent tagKeys and tagValues IDs in
resource.matchTagId. Do not bind at the project root. No inherited match
or different value may substitute for the exact resource association.
The retained zero project-deny and zero bucket-tag counts supply no protection.

| Value | Bind only here | Purpose |
|---|---|---|
| activation | oldx-staging-step05-v2-38472235077 | Four exact readers |
| fixture | oldx-staging-step05-fixtures-38472235077 | Backend reader only |
| publisher | oldx-step05-v2-publisher service account | Isolate the one token exception |
| locked | Six accounts (four runtimes, Client and new secondary) and five Run services (four protected and secondary) | Freeze account and service changes |

Use the exact email map in JSON and verify numeric UID continuity. The four
Run names in asia-south1 are oldx-c2-{backend,gateway,kms-reader,mediator}-h2ah.
Bind otherGateway using its privately approved full name and service UID
only. Secondary means a distinct keyless identity outside the 13-name roster.
No traffic tag is a Resource Manager tag.

1. For the eight matrix identities plus secondary deny list/update/delete
   on both buckets. Deny create except Publisher. Deny activation get except
   Mediator, Gateway, Backend and KMS Reader. Deny fixture get except Backend.
   Exact denied-principal lists avoid changing unrelated service agents,
   existing named residuals or separate cleanup actors. No wildcard Storage
   exception. No equivalence between an omission and an allow.
2. On locked and publisher accounts deny actAs, getOpenIdToken,
   implicitDelegation, signBlob, signJwt and setIamPolicy. Deny getAccessToken
   on locked accounts. For Publisher alone exempt the exact approved
   principal URI from the token deny, with the existing bounded token-only
   allow still required. No named Owner-wide exception.
3. On locked services deny update, delete and setIamPolicy. Do not deny
   run.routes.invoke or KMS signing needed by the reviewed runtime. This
   freeze also blocks legitimate rollouts, route changes and rollback.
   It must never be lifted while exposed to untrusted selectors.
4. All four public-set control rules exclude the project ServiceAgent
   principal set as a safety precaution per [Google's deny guidance](https://docs.cloud.google.com/iam/docs/deny-access).
   This is an unresolved bypass class, not a finding of necessity or
   permission to expand residuals. Do not silently drop this exception.
   Bind actual Run agent row 18 and upstream callers. Resolve Build 5,
   Scheduler 6, instance manager 7, Compute 8 and Workflows 19 individually,
   including identities outside the set. No working Client issuer, metadata
   or service-agent compatibility is inferred. If Client needs a non-agent
   getOpenIdToken path, this freeze blocks it. Require a separate exact
   Client-only issuer control before any use. Never exempt the issuer
   across all locked accounts.

## What the rules actually cover

All 15 distinct emitted permissions matched the official
[Deny support list](https://docs.cloud.google.com/iam/docs/deny-permissions-support).
[Principal identifiers](https://docs.cloud.google.com/iam/docs/principal-identifiers)
use IAM v2 URIs. [Deny conditions](https://docs.cloud.google.com/iam/docs/deny-overview)
support tag functions only. A false match does not deny. An unevaluable
condition may deny and cause collateral outage. [Project tag keys](https://docs.cloud.google.com/resource-manager/docs/tags/tags-creating-and-managing),
[Run service tags](https://docs.cloud.google.com/run/docs/configuring/tags)
and [service account tags](https://docs.cloud.google.com/iam/docs/service-accounts-tags)
are documented. Account tagging is Preview. [Storage tags](https://docs.cloud.google.com/storage/docs/tags-and-labels)
attach to buckets, never individual objects. Require authoritative effective
tag context for each checked permission. No assumption that a bucket tag
protects every object check, that a service tag limits service creation,
or that an account tag follows its identity when it is the caller.

Four new offline checks passed using pinned 7651254414 candidate and
7650855074 matrix bytes. No existing proof rerun. Under assumed tag matches,
130 of 137 negatives are directly targeted (16 list, 11 reserved get,
14 reserved create, 16 update, 16 delete, 57 complement). All seven intended
operations avoid the Storage denies. For each of those seven principal,
bucket and verb combinations the **entire other-object complement** also
escapes Deny. Preserve renderer equality on Object type and exact full name,
no other allows, Builder exclusions, alias and role-content controls,
authenticated no-drift and post-change enforcement. Secondary adds 18 modeled
denies beyond the matrix. All 137 effective negatives remain open and all
seven positives unexecuted. No provider validation or assurance of cleanup.

## Required controls outside this packet

* Project has no retained parent. Project-level support does not establish
  actual eligibility. Require distinct effective control of iam.denypolicies
  get/list/create/update/delete, tag definition, use, binding and unbinding,
  project IAM, custom roles and bucket policy changes. No Owner authority
  assumed. An actor able to remove tags, delete Deny, change the exception
  principal, mint keys or regrant itself administration defeats this design.
  serviceAccountKeys.create is listed, upload is not separately listed.
  No credit for a tag-scoped key or upload denial.
* services.create is listed but a future service has no existing service tag.
  Restrict creation, attachment, deployment, artifact changes, direct Build
  submission, legacy worker selection, jobs, VM metadata and federation at
  the **actual granting scope**, including the interval before and after
  the freeze. Restrict every caller capable of driving an exempt service
  agent. Keep existing Invoker, Config/Trust, cursor and signing limits.
  Keep conditional Reader R separate. No general project-wide deny.
* [Route A](BAJUTO_STEP05_GATEWAY_DECISION.md) remains the only proposed
  cutover. Reuse the same secondary digest only if compatible and preserve
  all four protected images. Require original secondary revision unreachable,
  no tags or restart, no in-flight work, and expiry of all issued access,
  identity, signed and delegated artifacts after the last possible renewal
  plus clock margin. Old Gateway credentials still clear the activation
  GET rule. Denying that principal would break the required positive.
  No rule revokes prior secret copies or independently signed artifacts.

## Conditional order and guarded inverse

No authorized operation. Any replacement requires fresh owner approval,
new exact objects, a recomputed matrix, private resource and permission
bindings, outage consent, recovery authority, ETags, before/after hashes,
credential horizon and enforcement receipts. No extension of the former
2026-12-14T06:22:59Z exclusive cutoff or earlier gates.

1. Establish independent administration and selector exclusion first.
   Finish approved secondary cutover and drain. Bind tags and Storage
   guards before any new rights. Preserve generation-zero creates and
   exact allows. Account and service freezes require separate phasing
   because Publisher policy edits, attachment actAs and service updates
   conflict with them. Require equivalent independent controls throughout
   every transition or stop before granting anything.
2. Require settled policy operations, exact readback, effective tag and
   enforcement evidence after each transition. [Propagation](https://docs.cloud.google.com/iam/docs/deny-access)
   can exceed seven minutes. A timer cannot authorize continuation.
   Require a proven cleanup actor outside the denied Storage subjects.
3. On abort keep the independent controls in force. Stop, settle and remove
   exact generations and Storage deltas while guarded. Use only approved
   post-ETag policy revisions to relax the specific service/account freeze
   needed for OFF restoration and Publisher inverse. Reconcile each change
   before the next. Remove only the attempt-owned Deny policy after baseline
   restoration, then its bindings, unused values and key. Never detach tags
   first or re-expose a historical Gateway. Stop on drift or ambiguity.

**Exact remaining decision:** require an administrator outside the unbounded
selector/impersonation paths who exclusively controls Deny, tags, IAM and
code attachment, including upstream service-agent callers, with demonstrable
historical credential cutoff. If the shared UID cannot meet that cutoff,
require separately controlled candidate identity, secrets and signing
authority or cancel. No further diagnostics or broader redesign authorized.
Product and Production OFF.
