# Bajuto Step 05 — Post-Compute-enable existing network inventory, owner verified 2 Dec 2026

## Exact owner-host read-only result (~01:12 IST)

Owner supplied screenshot from root `OLDX-Ubuntu-24.04` terminal after Compute Engine API was separately approved and `ENABLED_VERIFIED`. A finite metadata-only `gcloud compute networks list` and `gcloud compute networks subnets list --regions=asia-south1` in `oldx-staging` returned:

```text
VPC={"status":"VISIBLE_LIST","count":1,"items":[{"name":"default","autoSubnets":true}],"truncated":false}
SUBNETS={"status":"VISIBLE_LIST","count":1,"items":[{"name":"default","network":"default","privateGoogleAccess":false}],"truncated":false}
READ_ONLY_FINISHED
CLOUD_RESOURCE_WRITES=NONE
PRODUCTION=OFF
```

These are **actual owner-host metadata results**, not assistant direct access to Cloud. Exact subnet region is `asia-south1` because the list call was region-filtered. VPC `default` and `asia-south1` subnet `default` **exist and are visible**. Their existence is not proof of suitable CIDR capacity, absence of shared workloads, private routing, source Cloud Run service-agent permissions or isolation. No firewall inventory or exact subnet CIDR was read. Do not repeat these list calls.

## Distinguish existence vs. security/usage approval

The checked-in `deployment/four-role/manifest.json` still has `executionAllowed:false` and unknown four new OCI child image digests, Cloud Run revisions/URIs, secrets and networking selection. The actual observed network/subnet are **candidates, not an approved production or enabled staging network binding**. Do not blindly replace these manifest sentinels, launch four H2AH services, change IAM, or point the old H2W private OFF Gateway at a new image.

Existing proposed source topology is same-project internal-ingress Cloud Run and Direct VPC egress `all-traffic`, with private `run.app` and Private Google Access (PGA). Official guidance:
- https://docs.cloud.google.com/run/docs/securing/private-networking: calls from Cloud Run to an internal Cloud Run service need VPC-routed internal traffic; typical paths include all-traffic Direct VPC egress plus PGA, or PSC.
- https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc: no connector required, but role/network permissions, subnet IPv4 capacity and costs need review; /26 or larger supported subnet for Cloud Run is required.
- https://docs.cloud.google.com/run/docs/configuring/networking-best-practices: Direct VPC egress scales to zero and avoids connector idle-instance overhead.
- https://docs.cloud.google.com/vpc/docs/vpc: Google default VPC has pre-populated broad ingress firewall rules. A default VPC is not a dedicated isolated security perimeter.

Observed `privateGoogleAccess:false`: **not yet ready** for the proposed `all-traffic` + private Google endpoints path. Changing PGA on `default` may affect other resources on the shared subnet and is a separate cloud mutation requiring explicit owner approval and security review. Alternative is a dedicated staging subnet/VPC with PGA and restrictive firewall rules, which also requires explicit approval and grounded non-overlapping CIDR planning. Do not assume either option free from traffic charges or risk.

## Preserve completed milestones — DO NOT REPEAT

- Compute Engine API `ENABLED_VERIFIED` on one approved attempt. Preserve owner marker and receipt; do not repeat enable, H2AA/H2Z.
- A2J Mediator/Gateway/Backend/Reader local isolated OFF build/runtime PASS, health 200, Product 503, all cleanup REMOVED; consumed one-shot markers. No rebuild, tests, scans or probes repeated.
- Four newly proposed H2AH Cloud Run names each `NOT_FOUND_OR_NOT_VISIBLE`, not definitive absence. Do not repeat describes. Old separate H2W private OFF Gateway, H2M signing key version, H2R signing role and H2AG separate Reader identity already exist; do not recreate.
- Hosted identity, provenance, registry, actual private HTTP and bounded synthetic seller/buyer lifecycle remain NOT VERIFIED, Step05 ACTIVE, G2/G4/G8/security/hosted HOLD and Production OFF/NO-GO.

## Shortest safe next decision

ONE new **read-only** suitability check of exact `default` regional subnet metadata (CIDR prefix size and PGA state), optionally a **separately approved** exact VPC firewall-summary audit if selecting the shared default VPC. Then choose in advance whether to reuse `default` for temporary private staging with tightly scoped controls or provision a dedicated isolated network; get explicit separately scoped owner approval before modifying PGA/network/IAM. Do not manufacture a cloud deployment from local Docker IDs or enable public ingress as a workaround.

## 2 December 2026 ~01:15 IST — Exact subnet CIDR prefix confirmed: /20 PASS

The owner performed **one exact read-only** `gcloud compute networks subnets describe default --region=asia-south1 --format=value(ipCidrRange)`, with native WSL SDK and explicit `oldx-staging` owner identity. Terminal output:

```text
VPC=default
SUBNET=default
REGION=asia-south1
SUBNET_PREFIX=/20
CLOUD_RUN_SUBNET_SIZE=PASS
CLOUD_RESOURCE_WRITES=NONE
PRODUCTION=OFF
```

This establishes the existing `asia-south1` default subnet CIDR prefix is **/20**, exceeding the published minimum `/26` for Direct VPC egress. It does **not** prove available address headroom for concurrent workloads, firewall suitability, private Google API routing, VPC/IAM permission sufficiency or hosted service readiness. The full subnet IP address/CIDR is deliberately not published; only the prefix was retained. **Do not repeat subnet describe or the successful prior VPC/subnet lists.**

The original subnet metadata still has `privateGoogleAccess:false`. The proposed `all-traffic` internal Cloud Run-to-Cloud Run path in the checked-in source manifest requires properly configured Private Google Access. Enabling PGA on existing `default` is a separate Cloud mutation; do not attempt without explicit approval and consideration of other subnet consumers. The Google **default** VPC has pre-populated broad ingress firewall rules, so no automatic declaration of isolation or safety. The next distinct question is **one scoped, read-only firewall rule suitability assessment for the existing `default` VPC** before authorizing a shared-default vs isolated staging design. Do not run the firewall audit without separate owner approval if it was not explicitly covered by prior reads.

References:
- https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc
- https://docs.cloud.google.com/run/docs/securing/private-networking
- https://docs.cloud.google.com/firewall/docs/firewalls

A2J local four-role PASS and exact cleanup preserved; no A2J/H2AA/H2Z/Compute-enablement, image build or Cloud Run service describe repeats. `Step05=ACTIVE`, `Production=OFF`, security/G2/G4/G8/hosted HOLD.


## 2 Dec 2026 ~01:19 IST — default VPC firewall exact owner audit PASS (4 rules)

Owner's one approved **read-only** network-filtered `gcloud compute firewall-rules list` at `oldx-staging` returned `FIREWALL_AUDIT=READ_ONLY_PASS`, `RULE_COUNT=4`, `TRUNCATED=false`, `CLOUD_RESOURCE_WRITES=NONE`, `PRODUCTION=OFF`, `SECURITY=HOLD`. All 4 rules are active `INGRESS`, priority `65534` and are unscoped by `targetTags` or `targetServiceAccounts` according to the output:
- `default-allow-icmp`: allow ICMP from `0.0.0.0/0`
- `default-allow-rdp`: allow TCP `3389` from `0.0.0.0/0`
- `default-allow-ssh`: allow TCP `22` from `0.0.0.0/0`
- `default-allow-internal`: allow TCP `0-65535`, UDP `0-65535`, and ICMP from `10.128.0.0/9`

The owner-provided output lists `BROAD_PUBLIC_INGRESS_RULES=["default-allow-icmp","default-allow-rdp","default-allow-ssh"]`. **This is exposure in the firewall rule definitions, not evidence that any VM exists, has a public IP, or currently accepts external traffic.** This inspection only covered VPC firewall rules, not hierarchical/network firewall policies or effective Cloud Run ingress. Exact project evidence is from an owner WSL screenshot, not direct assistant cloud access.

## Architecture decision checkpoint — do not mutate without approval

Existing default VPC + subnet (regional `/20`) passes resource existence and minimum subnet size, but it is **not an isolated staging security perimeter**. `privateGoogleAccess:false` makes it unready for the checked-in all-traffic, internal-only Cloud Run service-to-service path without additional configuration; shared-default PGA changes might affect existing consumers. The three permissive Internet-sourced ingress rules and the full-range internal rule make using the shared default riskier than a purpose-built restrictive staging VPC.

**Proposed fastest safe option:** a **dedicated custom-mode VPC and one `asia-south1` subnet with PGA**, sized for actual A2J four-role concurrency, with scoped firewall posture and no public ingress; use Direct VPC egress (no always-on Serverless VPC Access connector), narrowly granted network use IAM and immutable Cloud Run provenance. This is a recommendation for a **separate future authorization packet only**, not permission to create anything or promise zero networking charges. Before creation, verify proposed CIDR nonoverlap, required external egress/Cloud NAT and cost, target firewall/egress policy, runtime service-account bindings and project quotas. An alternate shared-default approach would first require explicit review and authorization for PGA, egress constraints and effect on other users.

**No-repeat boundary:** Do not repeat VPC/subnet lists, regional /20 describe, this already-successful firewall audit, Compute API enable, H2AA/H2Z, all four H2AH service describes or successful A2J local Docker verification. Do not modify the four existing firewall rules, current old H2W private OFF Gateway, KMS/Reader identities, or source manifest `executionAllowed:false` placeholders without separate approvals. Step05 hosted acceptance still OPEN; Production OFF, security/G2/G4/G8/hosted HOLD.

Google guidance: https://docs.cloud.google.com/run/docs/securing/private-networking , https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc , https://docs.cloud.google.com/vpc/docs/vpc
