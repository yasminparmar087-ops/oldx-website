# Bajuto Step 05 — Dedicated Private Staging VPC + PGA Subnet Created (owner verified 2 Dec 2026)

## Owner-host outcome — exact one-shot

Owner supplied one screenshot from root `OLDX-Ubuntu-24.04` terminal at approximately 19:43 IST, following their explicit separate approval for **one custom VPC and one subnet with Private Google Access**. The guarded single execution reported:

```text
OWNER_PROJECT=VERIFIED
PROJECT_CIDR_OVERLAP=NONE_FOUND
EXISTING_RANGES_CHECKED=42
NEW_RESOURCE_NAMES=FREE
ONE_SHOT_MARKER=CLAIMED
VPC_CREATE=SUCCESS
SUBNET_CREATE=SUCCESS
VPC_VERIFY=PASS
SUBNET_VERIFY=PASS
PRIVATE_GOOGLE_ACCESS=TRUE
RESULT=PRIVATE_STAGING_NETWORK_CREATED_VERIFIED
```

**Exact created identities (as selected in the owner-approved one-shot):**
- Project: `oldx-staging`.
- Custom-mode VPC: `oldx-c2-staging-private-vpc`; BGP route mode REGIONAL.
- Subnet: `oldx-c2-staging-asia-south1`; region `asia-south1`; primary IPv4 `10.80.72.0/24`; Private Google Access `true`.
- Separate root-private marker: `/root/.oldx-step05-private-staging-vpc-subnet-create-once-20261202`; **CONSUMED, DO NOT RESET/RETRY/DELETE**.

Preflight checked owner/project, exact names not found and 42 existing primary/secondary project subnet ranges for overlap with candidate CIDR. This is a **project-subnet overlap check only**. It does not exhaust shared-network, peering, on-prem/other-project route overlaps or prove actual allocated-IP headroom.

Success is based on the owner's terminal output/screenshot of successful creation and two exact post-create `describe` identity checks, **not** independent assistant access to Google Cloud. The approved script performed only one VPC create and one subnet create plus read-only verification; no explicit IAM binding, firewall rule, VM, NAT gateway, VPC connector, Cloud Run, deployment, KMS or Firebase mutation.

## Already completed — DO NOT REPEAT

- Local A2J Mediator/Gateway/Backend/Reader default-OFF builds, runtime health and Product-disabled checks, exact cleanup all PASS. A2J consumed; do not re-run Docker/npm/legacy probes.
- Earlier Compute API `ENABLED_VERIFIED` once; H2AA historical state and its marker consumed. Don't re-enable API or re-run H2AA/H2Z.
- Previous default VPC `/20` and firewall four-rule read-only audits complete, no need to modify default or repeat those reads.
- New H2AH service name lookups returned NOT_FOUND_OR_NOT_VISIBLE under existing credentials and were already checked. Do not repeat without a distinct reason.
- Existing H2W older private OFF Gateway, H2M signing KMS version, H2R Gateway signing IAM, H2AG Reader identity/key-only roles remain preserved. Do not recreate.

## What this does NOT establish

A newly created network and subnet with PGA **do not** by themselves establish:
- Effective firewall policies, routing/DNS and external egress behavior, especially with `all-traffic`. Default custom VPC implied deny-ingress/allow-egress is not a complete policy or a cloud-hosted connectivity test.
- Permission for specific service accounts or the Cloud Run service agent to use the new subnet; no IAM policy was queried/changed.
- Existence of the four **new** Cloud Run services, release-ready immutable registry child image digests or independent provenance; `deployment/four-role/manifest.json` still has `executionAllowed:false` and placeholder identities.
- Hosted default-OFF 4-role service-to-service verification, realistic 6-stage authenticated seller/buyer Product lifecycle, security G2/G4/G8 clearance or Production launch.

The current agreed topology is **same-project Direct VPC egress (no VPC connector)** with `all-traffic`, PGA-enabled subnet and Cloud Run `internal` ingress. Google guidance: https://docs.cloud.google.com/run/docs/securing/private-networking and https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc . This private topology is a **candidate pending identity/routing/fail-closed test evidence**, not a release approval.

## Fastest non-repeating next gate

Perform one **source-only** mapping of the *existing* four-role manifest's network `UNKNOWN` fields to these verified names, leaving `executionAllowed:false`, new OCI child digests and secrets unknown. Decide which exact IAM and routing/firewall checks are missing *without repeating past audits*. Before any IAM modification, image publication, Cloud Run deployment, NAT or enabled service traffic, obtain separate explicit owner consent with exact effects/cost. Preserve Step05 ACTIVE, G2/G4/G8/security/hosted HOLD and Production OFF/NO-GO.
