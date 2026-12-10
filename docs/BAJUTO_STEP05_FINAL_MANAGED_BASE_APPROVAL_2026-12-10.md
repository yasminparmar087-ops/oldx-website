# Step05 final managed custom-base approval packet

**Attempt consumed. Last owner readback WORKING. Product and Production OFF.** Build `9731857c-c455-4fd8-8cd6-f850bc0ae081` is the one approved base-only build. Preserve its journal and both prior journals. The approval and invocation below are historical. The current handoff covers only missing post-build evidence and preparations for separately authorized work. [Owner status and constraints](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7583073408) · [Current Step05 handoff](OLDX_CURRENT_HANDOFF.md#10-dec-2026--step05-final-base-working-and-missing-only-handoff)

## Validation retained

GitHub run 48386488314, job 148598302513, completed at source `8b52f88693ec9c9aae6a4fe1ce247c8b981091de`. With four CPUs, 15,602,905,088 available memory bytes and 94,456,160,256 available Docker disk bytes, it completed the network-disabled Docker build and Node link, all in-recipe ELF checks and the read-only, network-none linux/amd64 UID/GID 65532:65532 Node v24.24.0 smoke. The compile instruction took 6276.8 seconds. The materials receipt is `02077afa4d6de575e89f4a4eb83ab847dea775b32de29013d827f5ef2362b2b0`. The local image config ID is `sha256:b66863259bf82af4238caddfafb24df2006cec716d79b4027d433722d6c139b5`. Managed publication and independent provenance are still pending. [Issue #17 validation receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7573221385) · [GitHub job](https://github.com/yasminparmar087-ops/oldx-website/actions/runs/48386488314/job/148598302513)

The scratch image assembles its bundle at `/etc/ssl/certs/ca-certificates.crt` and lacks the compiled default directory `/usr/lib/ssl/certs`. The final stage explicitly sets `SSL_CERT_DIR=/etc/ssl/certs`, and the smoke requires that setting, the existing bundle setting and directory accessibility. The unpack and compile instructions and Node source retain their validated bytes. The Debian refresh below changes one compiler package and preserves the other 124 package pins.

The focused offline test extracted the locked Debian CA package after verifying its SHA-256 and recreated the bundle using the recipe's exact sort and PEM normalization. Bundle SHA-256 is `e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7`. Host OpenSSL accepted bundled ISRG Root X1 and rejected an unrelated self-signed fixture with error 18 using the bundle as its only trust source. Host Node v24.22.3 with `--use-system-ca` loaded 148 distinct fingerprints in both cases, including ISRG Root X1 and excluding the fixture. A deliberately absent directory reproduced the warning. The corrected directory produced empty stderr. Full compilation was reused, and final-image smoke and independent TLS verification are still required on the managed candidate.

## Debian security refresh and focused validation

The official `trixie-security` InRelease dated **2026-12-10 09:44:06 UTC** is signed by both existing pinned Debian Security keys and valid until **2026-12-17 09:44:06 UTC**. Its SHA-256 is `1ae86abe6b5f32c593952a12bae0a5079dd625cdc8810a05946f03d0b0b1afc4`. The signed amd64 catalog is 328,432 bytes with SHA-256 `56563d7fefdd17952367350070b4b27381bd8a46d814182e38ffd582142a0855`. The index and the exact signed by-hash object matched. [Official InRelease](https://deb.debian.org/debian-security/dists/trixie-security/InRelease) · [Signed by-hash catalog](https://deb.debian.org/debian-security/dists/trixie-security/main/binary-amd64/by-hash/SHA256/56563d7fefdd17952367350070b4b27381bd8a46d814182e38ffd582142a0855)

The comparison covered all 125 locked package names and both applicable binary architectures, amd64 and all. All 24 security rows matched the old lock, 101 stable package names had no row in the security catalog, and the 24 present names had one newer applicable version. The sole update was compiler-only `linux-libc-dev` from `6.12.118-1` to `6.12.121-1`. The new official package matched its signed 3,172,564-byte size and SHA-256 `7fbca56fa4db7ae4c5595b443eb3ff4dec98ab1294a79140d19e6dc9fb8c8904`. The refreshed closure matched all 125 pins against the same catalog with no newer applicable version or changed same-version material. The prior source checkpoint retains the old lock and evidence.

Focused validation checked both package bytes and control metadata. The package has no Depends or Pre-Depends and is extracted only into the compiler root. The old and new packages each contained 1,974 headers with seven changed and none added or removed. A literal include search in the digest-verified Node source found references to the changed `linux/version.h` in bundled OpenSSL and ngtcp2's libev. The release uses shared OpenSSL, and both header versions satisfy the same version cutoff in libev. No additional full Docker run was performed. The retained run supports the existing toolchain recipe and runtime. The updated compiler closure still goes through the full compile, ELF checks and bounded nonroot smoke in the approved managed build before any publication.

At execution, the launcher authenticates the current InRelease with both pinned signers, checks origin, suite identity, date, expiry and the reviewed minimum publication date, then fetches the size- and SHA-bound index by hash. It compares amd64 and all security rows to the entire closure using Debian version ordering. A newer applicable version, changed bytes at the locked version, or absence of a locked security row stops admission. Unrelated changes to a valid newer release or catalog can pass. The journal records the comparison, release and catalog digests, checked time and closure hash, and the independent verifier binds that receipt to the intent and acknowledgment. Ten focused tests passed. The retained official bytes passed the new check and gpgv rejected a modified copy of the official InRelease.

## Exact managed request

| Binding | Value |
| --- | --- |
| Source branch and commit | `step05-v2-base-final-source` at `79f6113dfb4490d4d08104f1ee2b24be062111fb` |
| Attempt | `5e85291d27f349c6` |
| Project and location | `oldx-staging`, `asia-south1` |
| Worker | Default hosted pool, `E2_HIGHCPU_8`, 100 GB, four compile jobs |
| Builder | `oldx-step04-build@oldx-staging.iam.gserviceaccount.com` |
| Time limits | 540s acquisition, 10200s build and smoke, 10800s overall, 600s queue TTL |
| Destination | `asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base:v2-base-79f6113dfb44-5e85291d27f349c6` |
| Exact request SHA-256 | `10e6cdeaffb7a7ec55b0583920a938ca7765da24c3bf8259490768e3f0c51ab3` |
| Proposal SHA-256 | `dfafef9a1e5e6c4cc86474568168c81959b73e0bb95454c21b47872d8202dc22` |
| Closure SHA-256 | `0e7b10801bda798e336ef9e82469caea1d5be4468624a075685d6cdbc20980f7` |
| Signed input lock SHA-256 | `27f314cbd416b1cabc99d3a8a4b80e00c3dd3bb491ff166f9e23663a036393fb` |
| Expected new materials receipt SHA-256 | `922e31fe673356b2c5070d3fc38e2e2610be5b251873c8e0a0266ba8636f1836` |
| Recipe renderer SHA-256 | `1e5cca40e64deef9c923154c6b237b6fa0a03648ea0f30a1bbaf016cb81bc769` |
| Debian security freshness helper SHA-256 | `ef73cf254e7f91f346382d2263cc11e827ce2661e45477466220ddf05473cd20` |
| Node freshness and PAB helper SHA-256 | `a5990d89a63c6737628d22e4a759cd857327a32f086219694dbc9e059b05bb30` |
| Owner launcher SHA-256 | `64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67` |
| Offline verifier SHA-256 | `f84f76ba5d927043958d41ba569e3330e9e4b2d62b25b2bf066c980f59f5c268` |

The offline Docker and smoke step has 65m23s beyond the observed compile instruction. The two step limits sum to 10,740s, leaving 60s beyond the combined limits within the overall bound. Google documents a 24-hour maximum. The worker has 8 GB advertised memory, below the GitHub validation runner's measured available memory. Its full build time and peak memory remain unmeasured. At Google's published Mumbai regional rate of US$0.016224/minute, 180 minutes is about US$2.92 in worker charges, before any logging, registry, scan, network charges or tax. The 100 GB build disk is within the listed included amount. [Cloud Build schema](https://docs.cloud.google.com/build/docs/build-config-file-schema) · [Regional pricing](https://cloud.google.com/build/pricing-update) · [Worker specs and disk pricing](https://cloud.google.com/build/pricing)

The raw request binds the worker, bootstrap and frontend digests, absolute staged Dockerfile, package and smoke pins, GitSource, managed VERIFIED provenance, shared build volume, output tag and all timeout values. The offline renderer reproduced its exact bytes and both shell steps passed syntax checks. [Exact request](../deployment/four-role/v2-custom-base-final-request.json) · [Proposal and per-file pins](../deployment/four-role/v2-custom-base-build-proposal.json)

## Journal custody and authority

Keep both consumed owner journals and their approvals intact. The new launcher checks saved claim, request, intent and acknowledgment bindings before it retrieves credentials. The prior terminal failures and tag absences are retained from the owner receipts. No historical probes are needed.

| Consumed Build ID | Request SHA-256 | Acknowledgment SHA-256 |
| --- | --- | --- |
| `6d0d10f6-8dfe-4634-80d7-ffa89ab00c86` | `3745fee880d542666675fde8e5baab026c50952daafbdb1bce97f0a576875940` | `ac86d89022d4fcde3a9e64849fffd93d51fa65053c129ea6b56034863f867482` |
| `d75888c8-d6f8-44cb-b8db-497c6b8314f3` | `b44ef1426fdbaaa278f7a4be5ead464bbe1d2f9fbe768e4b87b0392d5438615a` | `d39dfa4d70f4274a65712da11e1bd66ecdb3ebcae4b0c089387fe583f4bc66b4` |

[First failure and tag receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7561584866) · [Second failure and tag receipt](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7562714512)

The launcher reuses the bounded PAB alternative for the existing Cloud Build service agent's `iam.serviceAccounts.getAccessToken` on the exact builder and `containeranalysis.occurrences.create` on the exact staging project. Deferral requires a fresh matching HTTP 200 tuple, Allow granted, Deny clear and both PAB and overall `UNKNOWN_INFO`. The five builder decisions must all be `CAN_ACCESS`. Evidence changes stop admission. The remaining preflight checks exact reachable GitSource, four enabled APIs, existing owner permissions, immutable repository identity, new-tag HTTP 404 and bounded Node/Debian security freshness. Separate post-build attribution remains required for both deferred actions. [Prior bounded PAB decision](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7560546197)

## Historical approval and one-shot submission — attempt consumed

The prior `NameError` fix is retained. The subsequent `MATERIAL_FRESHNESS / DEBIAN_SECURITY_INDEX_CHANGED` occurred before credential lookup or a journal claim. The applicable header update changes the source, exact request and destination tag. The existing attempt ID and both consumed journal bindings are preserved. The launcher stops if the attempt directory already exists.

Review the packet and mechanism together. Fresh owner approval must be an exact plain-text Issue #17 comment from `yasminparmar087-ops`, using an open UTC interval of at most 20 minutes.

```text
APPROVE STEP05 FINAL BASE BUILD
mechanismSha256=64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67
requestSha256=10e6cdeaffb7a7ec55b0583920a938ca7765da24c3bf8259490768e3f0c51ab3
priorBuildIds=6d0d10f6-8dfe-4634-80d7-ffa89ab00c86,d75888c8-d6f8-44cb-b8db-497c6b8314f3
deferOnlyTwoPabUnknownInfo=true
approvedAt=YYYY-MM-DDTHH:MM:SSZ
expiresAt=YYYY-MM-DDTHH:MM:SSZ
acknowledgedCost=true
```

The consumed invocation was prepared for the owner-root checkout of the **packet** branch `step05-v2-base-hosted-validation` inside that window. Replace `OWNER_COMMENT_ID` with the new approval comment ID.

```bash
printf '%s  %s\n' 64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67 scripts/step05-v2-base-final-once.py |
  sha256sum --check --strict - &&
  python3 scripts/step05-v2-base-final-once.py \
    --reviewed-sha256=64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67 \
    --approval-comment=OWNER_COMMENT_ID
```

The exclusive new directory is `/root/.local/state/oldx-step05-v2-base-final-5e85291d27f349c6`. It stores the exact approval, request, admission evidence and intent before one Build POST. An uncertain response keeps the marker consumed for read-only reconciliation. There is no automatic retry.

## Post-build acceptance

The owner approved an owner-controlled automated option for this build and private staging only. Use the current key approval, evidence, and execution contract for that mode. The receipt is distinct from the independent-verifier receipt contract below. [Owner-approved automated verification](OLDX_CURRENT_HANDOFF.md#10-dec-2026--step05-single-owner-automated-base-verification)

Read the exact new Build ID and acknowledgment from `004-BUILD_ACCEPTED.json`, then the terminal status and exact tag/result digest. Upon success, hand the independent nonroot verifier private copies of `approval.json`, `exact-request.json`, `002-BUILD_INTENT.json` and `004-BUILD_ACCEPTED.json`, plus the exact Build, signed provenance, raw registry manifest and config, materials receipt, digest-specific Syft and Grype evidence, signed verification receipt and separately approved verification key. Run the pinned `scripts/step05-v2-verify-built-base.py` with the private evidence directory, acknowledgment SHA-256 and approved key SHA-256. Verify exact digest custody, signed Google hosted provenance, locked materials, final runtime linkage and TLS positive/negative behavior, file-to-SBOM reconciliation and current scan disposition. Resolve both PAB action attributions from build-specific evidence. A staging rehearsal and the four-role build each remain separately gated.
