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
