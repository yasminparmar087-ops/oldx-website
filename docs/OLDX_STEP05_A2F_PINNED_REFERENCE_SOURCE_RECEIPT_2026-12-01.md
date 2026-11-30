# BAJUTO Step05 — full pinned-reference/expected-ID source correction

1 Dec 2026 IST. Starting remote HEAD902485cd8489af769d32fa051827b1584947cb20; security-hardening-review only. Final commit/full command in Issue17; commit cannot self-embed its own SHA. Source-only task, NO execution consent implied.

## Proven evidence versus unknown cause

Owner actual read-only proof: A2F marker ABSENT; Builder inspect by saved image ID NOT_FOUND, exact pinned docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 with linux/amd64 PASS; returned local ID equals saved, approved RepoDigest verified. Internal daemon/containerd resolver cause UNKNOWN. Do not infer image deletion, digest incompatibility, need for pull or actual create-by-ID failure. Prior owner stage diagnostic: other source/tools/history/daemon/API/D-storage/runtime/cleanup-evidence stages PASS. Prior Packet1 exact stopped-probe cleanup actually REMOVED_ABSENCE_CONFIRMED per Issue17; no repeat cleanup needed.

No new owner host diagnostics/private receipt reads were made. All old C/D/E/cleanup markers, images, scans, four manifest proofs and receipts preserved. A2F was never claimed in the failed preflight. This correction deliberately renews SOURCE-PINNED A2F (per approved plan alternative) rather than inventing another marker/stage. Requires NEW explicit approval for changed code, never a blind old-command rerun or marker reset.

## Exact changes / all affected paths

- NEW scripts/step05-pinned-base-reference.mjs: typed frozen {dockerLookupRef,expectedImageId}; exact two approved immutable repo@digest values only. Shared inspectPinnedBase(s) always uses image inspect --platform linux/amd64 canonical pin, then original strict RepoDigest/OS/arch/variant/no-volume/healthcheck verification AND equality to historical saved ID. Reject malformed/contradictory pairs and incomplete process; no image-ID, tag, registry or pull fallback.
- scripts/step05-stage-a2f-control.mjs: marker-free preflight uses shared exact-ref inspection for BOTH bases, saved IDs remain expected proof. Its read-only adapter now rejects bare image-ID/mutable/unapproved base lookups before transport. Existing source/tools/history/cleanup/current-absence/storage/API/readonly gates remain intact.
- scripts/step05-stage-a2c-once.mjs: post-marker identity rechecks use same helper; verified lookup ref and expected ID passed separately to both base Node probes. Both runtime and builder pairs retained through version results. ALL FOUR source-import containers use approved runtime pin plus saved expected image ID. Every role beforeBuild rechecks both canonical pins against original expected IDs. No remaining base-ID-as-lookup in the modern A2F path. Shared modern A2E branch benefits from same correction but remains consumed/not reactivated; legacy C/D and candidate image policy untouched.
- scripts/step05-stage-a2c-session.mjs: optional explicit dockerLookupRef separate from existing image (expected ID). Pinned lookups permitted ONLY appropriate base-node role or valid source role; candidate runtime cannot substitute a base pin. Create uses exact pin with --pull=never AND explicit --platform linux/amd64. Actual container Image is still strictly compared to expected saved ID by unchanged owner/image/security validator before start and cleanup. Receipt keeps actual expected imageId separately from lookup ref. Bad refs rejected before resource marker/transport. No reference->ID fallback.
- NEW scripts/step05-pinned-base-reference.test.mjs:30 focused cases, injected Docker transport with real shared session/temporary markers/readonly source roots and cleanup gates. No old suite replay.

Local candidate build result handling remains: unique owned local tag inspected, validated ID captured, candidate create by local ID. This task does NOT prove how newly built candidate IDs will resolve on the daemon and does not change that policy globally. No actual Builder create failure was observed; preventing this untested risk is a source correction, not claimed live proof. Image index/repository pin, selected local ID and config/child proof remain distinct.

App/features/Firebase, four Dockerfiles/locks/base pins/deploy settings and blocked A2 unchanged. Node24>=12/nonroot/network-none/read-only/default-OFF/health200+Product503/SIGTERM/OOM/ownership/resource/log/mount/cleanup gates unchanged. Images/scans not replaced or accepted.

## Actual NEW focused verification

~~~text
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules --test scripts/step05-pinned-base-reference.test.mjs
~~~

**30/30 PASS,exit0,0 failures/skips/cancellations,1733.116945ms**, first run. Positive owner-shaped ref-PASS/ID-NOT_FOUND transport; both preflight pairs, post-marker helper and every role pre-build; wrong digest/changed historical ID/OS/arch/volume, missing/permission/daemon/timeout/overflow/partial/malformed; inconsistent pair/allowlist; BOTH base Node create with pinned ref/explicit platform/pull-never and unchanged expected-ID inspector; all4 readonly source checks; creation image mismatch/no start or unsafe removal, failed create/no pull/retry, cleanup rm/absence uncertainty; beforeBuild changed-ID blocks even Mediator; changed imports cold default-OFF. Transport is synthetic; no image acceptance implied.

Node syntax5/5 and git diff --check PASS. Reviewed full downstream lookup usages; actual application/package source unchanged, so historical all4 static84-module/92-COPY and81-case evidence preserved, NOT rerun. No historical81/71/72/40/36/38 suite, old one-shot, live Docker (even read-only), pull/build/scan/npm install/registry/SDK/Cloud/CI/paid action. Owner dirty Handoff/.firebaserc untouched via separate checkout.

## Remaining real blockers

Fresh code needs new owner consent. Actual fresh preflight/cache/cleanup/proofs/API/D-storage must pass; marker must remain absent. Actual Node24>=12 versions/uid for both bases, create-by-ref container identity/startup,2 npm materializations,4 source-import containers, Mediator and conditional3 images/OFF HTTP/SIGTERM/cleanup are NOT_RUN. New-image security/SBOM/raw OCI provenance and hosted Seller–Buyer acceptance still independent later approvals. Underlying ID resolver cause unproven; no CVE elimination/risk waiver or G2/Step05 DONE claim.

## ONE new renewed-A2F owner packet — NOT APPROVED/EXECUTED

Approve this NEW immutable source exactly once in existing root D-backed OLDX-Ubuntu-24.04/local Docker: isolated GitHub clone/read; fresh marker-free source/tool/history/4-proof/cleanup-marker+rm+absence/current-absence/static/daemon/API/storage and BOTH exact pinned-reference+saved-ID checks first. Only READY may claim the still-unused A2F marker. Then2 nonroot Node24>=12 probes created by exact pins (--pull=never,linux/amd64),2 isolated anonymous locked npm checks,4 readonly/network-none pinned-runtime source checks, ONE Mediator local linux/amd64 build/full health200/Product503/OFF/SIGTERM0/OOMfalse/owned cleanup. Gateway->Backend->Reader only on full predecessor PASS. Keep original limits24GiB admission/100min admission/20min builds/cleanup reserve/8MiB logs, STOP/no retry. Never clear any consumed marker or repeat old cleanup/pulls/scans.

NO deliberate base pull/tag/prune/fallback/download needed. Existing --pull=false candidate builds may still read anonymous exact-pinned base metadata/layers and locked dependencies; not a zero-network or hard-byte guarantee. Timeout does not prove daemon cancellation, preserve partial resources and STOP. Local CPU/disk/internet only; source task incurred no infrastructure charges. No paid API/CI/Cloud Shell, registry push, Cloud/Firebase/IAM/Billing/deployment/production/CVE acceptance.

ONE SHA-verified WSL root command AFTER new separate explicit owner approval (final SHA substituted in Issue17):

~~~bash
APPROVED_SHA='<FINAL_VERIFIED_REVIEW_SHA_FROM_ISSUE_17>'; work=$(mktemp -d /root/oldx-a2f-pinned-source-XXXXXXXX) && git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work" && cd "$work" && git merge-base --is-ancestor "$APPROVED_SHA" HEAD && git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json && test -z "$(git -c core.fsmonitor=false status --porcelain)" && printf '%s  %s\n' 'bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5' 'scripts/step05-stage-a2f-once.mjs' | sha256sum -c - && /root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules 'scripts/step05-stage-a2f-once.mjs' --execute-a2f-once --approve-two-base-probes-and-four-source-checks --approve-locked-npm-and-mediator-first-builds --approved-source-sha "$APPROVED_SHA"
~~~

A2F entrypoint LF SHA256 remains **bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5** because entrypoint dispatch did not change. NEW approved Git commit +clean-source diff binds all modified imported helpers; old cde0e7... approval cannot authorize this changed implementation.

LF changed-source hashes:

- scripts/step05-pinned-base-reference.mjs: aa7b5e5f2f4291301bf305013c38bb8406b0327b33cef52e1564214dce3fc6d4
- scripts/step05-pinned-base-reference.test.mjs: 2b190d745415248f1b4f24eb1ab6a7183937c4dc70c16f0d1dd85062b7e781c2
- scripts/step05-stage-a2c-once.mjs: 5f860f939502663079ac5ba8de3e8e435ab6589225305d67e1a109386793bbc4
- scripts/step05-stage-a2c-session.mjs: cb398a990da39edd9a143da17e1406f82b5b3a7450ee55cdace097fa17c8dd84
- scripts/step05-stage-a2f-control.mjs: 0ff4e8ef4517ca08e512b428c1c4f7a86b74d5c4e29ea88a01c510be05f9de4d

Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO;15-step sequence preserved.
