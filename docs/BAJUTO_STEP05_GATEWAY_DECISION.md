# Step05 · minimum Gateway change and dependency decision

Issue #17 checkpoint 7652019570. **Reject rehearsal b7522402129 on the
available evidence.** Do not schedule A, B, R or a suspension. Preserve
Product and Production OFF, G2/G4/G8 and the existing exclusive cutoff
2026-12-14T06:22:59Z or earlier. No extension or replacement run authorized.

The owner-appointed technical review 7651981756 could not bound selection,
resumption or renewal. Neither service identity change supplies that control.
Choose **A first only if the following boundary can be enforced**. If the
old shared identity cannot be contained, B is the minimum candidate split
only after the same controller problem is resolved. No full redesign.

| Dependency | A · move secondary | B · move candidate |
|---|---|---|
| Identity | One distinct keyless secondary UID | One distinct keyless candidate UID |
| Revisions | One new secondary revision, same verified digest if compatible | Candidate revision on protected Gateway, old protected pin stays at 100% |
| Protected images | Reuse all four unchanged | All four validate the old UID. A Gateway-only rebuild cannot work |
| Former identity | Keeps all protected access. Must exclude every old secondary execution and credential | Must be excluded from new activation, secrets, signing and candidate authorization |
| Operational impact | Secondary cutover, possible dependency outage | New contract, downstream trust, release and image evidence. No secondary cutover |

## 1 · Enforceable boundary required before either route

The minimum separate decision is to reserve **control over which code can
obtain or use rehearsal authority** to the exact approved operators and
workloads. Use existing resource-scoped controls where demonstrably effective.
For each edge bind actual member/UID, source policy, condition, inherited
access and inverse. No specific unauthorized member is identified in the
retained export. No speculative IAM removals.

* Only the named change operator may attach the selected identity to the
  exact approved revision and image. Exclude other service/job create or
  update, tag, traffic, scaling, IAM administration and actAs combinations,
  including delegated automation. Scope any temporary attachment right
  to the relevant account and remove it after reconciliation. Restrict
  artifact substitution, Build submission, trigger and worker overrides,
  including legacy worker, Scheduler/Workflows, VM/template and federation
  selectors. A project-wide editor able to reattach or delegate defeats
  both routes. Preserve the enumerated residual scope only.
* Exclude unaccepted direct or delegated token issuance, OpenID, implicit
  delegation, JWT/blob signing, key creation/upload and policy changes.
  Bind all incoming paths to privileged destinations, including service
  agents and application callers. Use the prior 104 pairs/286 observations
  for existing identities. Neither new account inherits that proof.
* Exclude alternate database writers, SDK/Auth/Rules influence and previously
  modified synthetic data. Retain the [conditional R delta](BAJUTO_STEP05_AB_APPROVAL.md)
  only if necessary. It removes one default-database binding, affects all
  customReader consumers and restores against the attempt post-ETag. It
  cannot by itself establish data isolation. No automatic G/S outage.
* Determine last possible issuance after drain and terminal expiry of every
  reachable access/ID token, exchange, session, delegated chain and signed
  artifact including clock margin. No fixed waiting interval. Exclude
  persistent secret copies, keys, queued dispatch and renewal separately.
  Unknown expiry or continuing mint authority fails this gate.

If retained authenticated controls cannot demonstrate these exclusions,
the minimum next owner decision is separate administration of the rehearsal
identity attachment, approved code, data and signing/secret policies outside
the reach of the unbounded controllers. If existing policy scope cannot
enforce that separation, stop. A separate project or migration is outside
this approval. No inventory or generic diagnostic round is requested.

## 2 · Route A change set if admissible

1. Bind the single nonprotected Gateway service by full name, UID, ETag,
   generation, resolved latest revision, immutable image digest, traffic,
   IAM and template. Exclude all four protected services. Existing identity
   is oldx-c2-private-gateway in oldx-staging, UID 107238619872767759560.
   Require a distinct, verified keyless account outside the 13-name roster.
   No suitable unused account is established. Creation would require
   separate iam.serviceAccounts.create approval. No user keys or token grants.
2. Start with zero protected permissions. No activation/fixture access,
   Config/Trust/cursor access, protected Invoker, signing or delegation.
   Bind only documented secondary dependencies. If its image requires
   the protected UID, key, secrets or an indistinguishable signer, reject
   reuse. No evidence confirms that secondary compatibility today.
3. With separately approved run.services.update and iam.serviceAccounts.actAs,
   replace only template.serviceAccount. Preserve the digest, unrelated
   template fields and untagged latest 100% policy. This creates a revision
   and latest can switch immediately. Obtain outage consent and quiesce
   producers first. Require observed new UID, ready revision, exact route,
   dependency health and no other change. Four protected old pins stay put.
4. Before granting rehearsal rights, exclude the original secondary revision
   from traffic, tags, minimum/background instances, restart and replay.
   Require drain and credential bounds from section 1. If reactivation
   remains possible, A fails even at zero traffic. No historical revision
   deletion approved. Reconcile the added subject and all incoming edges
   against the unchanged obligations plus its complete Storage exclusions.
5. Rollback before exposure may explicitly pin the original revision with
   its settled ETag only after confirming no rehearsal authority is exposed.
   A latest selector would still point to the replacement. Exact original
   latest behavior requires a separately approved new revision of the
   original template. After exposure first settle, remove run grants and
   material, exclude replay and verify OFF. Never automatically reconnect
   the shared UID. Freeze on drift. Remove only attempt-owned permissions.

[Projection and routing comparison](../scripts/step05-secondary-gateway.py)
use normalized private facts, never update bodies. They do not authenticate
supplied evidence or infer keylessness. They refuse a protected target,
roster collisions, mutable image, changed baseline and ambiguous routes.
Even a matched post-state reports unresolved history and no execution.
No real secondary template, account UID or ETag was fabricated.

## 3 · Route B dependency delta if A cannot contain history

* Pin the new email and numeric UID exclusively in four-role/contract.mjs
  and the active signing/status checks. No alternate-UID fallback. Update
  step05-v2-metadata-preflight.py, release and custody subjects, renderer
  activation recipient in step05-storage-iam-owner.py, policy projection
  and approval digests. Preserve original proofs for their original inputs.
* All four Dockerfiles and copy closures include the same contract. It loops
  over every role and rejects a different principal or UID before acceptance.
  Also trace c2-h2-private-gateway-signing-composition.mjs,
  c2-h2-lifecycle-signing-status-contract.mjs, c2-h2-independent-kms-reader-ports.mjs
  and c2-h2-gateway-kms-synthetic-transport.mjs. Preserve historical-only
  factories. Verify active references before editing. Rebind four affected
  image digests, provenance, security and OFF acceptance only under new
  approval. No base rebuild implied. Existing images remain rollback evidence.
* Replace Gateway activation GET only. No list or fixture access. Bind
  run.routes.invoke for Backend and KMS Reader only and update expected
  subjects. Keep the other four Invoker edges. Existing service-level
  Invoker may reach tagged candidates, so require rejection of old UID
  through every application and ledger entry and effective caller controls.
* Bind secretmanager.versions.access only for Config and Trust, never
  cursor. All four roles require matching attachments. Use isolated secret
  resources if old access would reach new versions. Bind only
  cloudkms.cryptoKeyVersions.useToSign on a separately controlled signing
  key if the old principal retains equivalent signing power. A new version
  under shared authority is insufficient. Rebind H2S_VERSION, public key,
  SPKI, status reader, verifier and release trust. Exclude prior material
  from new acceptance before granting anything.
* Roll back with the old private OFF pins still at 100%. Stop candidate
  calls, settle, remove candidate routing and attempt-owned access against
  post-ETags, reconcile secret versions and key custody. Never grant the
  former principal the replacement material. No key destruction implied.

## 4 · Decision envelope and focused verification

A future separate approval must name one route, exact private UIDs, resource
names, policy and template hashes, before ETags, operators, dependency
outage, UTC, drain and terminal expiry, inverse and stop owner. Require
actual enforcement and no-drift evidence before admission. Preserve all
137 effective negatives as open and seven operational positives as deferred.
No new identity is covered by the original matrix. Preserve five UNKNOWN_INFO,
two Base UNATTRIBUTED, common control and [ordered operational gates](BAJUTO_STEP05_AB_APPROVAL.md#single-operational-approval-envelope-and-recovery).
No approval for grants, provisioning, new reads, build, signing, deployment
or a window.

Four new offline cases passed in scripts/step05-secondary-gateway.test.py
covering identity-only substitution and surviving history, roster aliasing,
baseline drift/protected targets, and Route B dependency on the common pin.
No old tests, provider calls or image builds performed.
