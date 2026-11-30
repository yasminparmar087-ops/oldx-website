# BAJUTO Step05 — A2F consolidated source repair and TWO separate approval packets

30 Nov 2026 IST. Starting remote HEAD127b137b58d2a19fc2c63085555a9a69d68211da; security-hardening-review ONLY. Final commit/full substituted commands in Issue17 (cannot self-embed commit SHA). Source task only: cleanup/A2F execution NOT authorized or performed.

## Verified baseline and exact target

Owner22/22 actual audit: PortBindings={} is safe, Binds=null/no published ports/none network/other controls PASS. Original JS truthiness rejects {}; same check traps cleanup. A2E probe last owner-observed PRESENT_NOT_RUNNING, cleanup UNKNOWN. Both base Docker identities historic PASS; actual Node/npm/source/candidate runtime not accepted. C/D/E consumed, never rerun/reset.

ONE bounded passive local filesystem read of existing A2E marker/summary/two saved inspect records established exact identity only. Both records agreed; saved Running/Paused/Restarting=false. No new Docker inspect, audit, raw Docker JSON/env or SDK/Cloud operation. Saved state is NOT fresh current status; immediate-before-cleanup recheck required.

~~~json
{
  "containerId": "98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275",
  "image": "sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec",
  "attempt": "27ad6a71db73b1fd42c8edfd",
  "sourceRevision": "73ee3a2fa2a21e5d5ce1b001934e0599ada13ac0",
  "name": "/oldx-a2e-base-runtime-27ad6a71db73b1fd42c8edfd",
  "scope": "oldx.stage-a2e.builder-only.mediator-first.v1",
  "role": "base-runtime"
}
~~~

Cleanup plan SHA256 over canonical tuple JSON: **b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9**. Tuple/source checksum independently cross-checked against actual exported constant. No guessed ID. Owner dirty Handoff/.firebaserc preserved via isolated source checkout.

## Exact source changes and evidence limits

- scripts/step05-four-role-candidate-support.mjs: PROVEN actual empty PortBindings fix; null/undefined or empty plain map only. Reject arrays/strings/0/nonempty maps/PublishAllPorts; inspect secondary NetworkSettings ports/endpoints/gateways. EXPOSE metadata and null/empty-array per-port entries do not publish ports. Preserve none networking and numeric resource/owner/image/attempt/role requirements. Strict empty Binds list/mount/tmpfs/volume-from/device/privileged/cap-add/SecurityOpt/OFF-env types. No arbitrary truthy/falsy acceptance.
- Shared source bind check: one exact canonical Linux host source -> /app, effective RW=false, ro plus optional rprivate tokens in either order, private propagation only. Reject extra mounts/binds/rw/shared/unknown options/dot-path drift. Current observed Binds=null; future source-mount normalization cases are synthetic, not claimed actual failures.
- scripts/step05-stage-a2c-session.mjs: same strict semantic startup/cleanup validator, no cleanup bypass. Fixed A2F profile; source root realpath/non-symlink/root-owned/readable-unwritable and WorkingDir=/app checks before start; writable root blocks create. Complete duplicate-free inspect JSON. Bounded local log config, RestartPolicy=no/retry0, exact source/scope/Entrypoint/Cmd retained. Durable primary evidence before mutation, then exact-ID rm acknowledgement AND confirmed absence before REMOVED. Missing [] stdout accepted only with exact known-target missing error; unknown daemon/auth/nonempty result remains UNKNOWN and blocks later builds.
- NEW scripts/step05-stage-a2f-control.mjs: fixed exact cleanup tuple, private historical/source/tool/proof verification, structural read-only Docker adapter, marker-free preflight, exact stopped-state validator, one-removal controller and cleanup-evidence verifier. Read-only Git uses GIT_OPTIONAL_LOCKS=0/hooks/fsmonitor off. No preflight write/mkdir/claim/install/pull/create/start/build/scan; aggregate static role failures return safe matrix. Adapter also denies buildx --check.
- NEW scripts/step05-a2e-exact-stopped-cleanup-once.mjs: separate default-OFF exact-ID+plan-hash+approved-source consent; only fresh exact inspect, ONE non-force/no-volume rm ID, after-inspect. No stop/start/kill/prune/unrelated deletion. Requires exact image/name/owner/attempt/scope/source/role/Node command/resources/network and stopped/not-paused/not-restarting/not-dead/exit0/OOMfalse. Private evidence before marker/removal; no retry.
- NEW scripts/step05-stage-a2f-once.mjs: read-only preview and separate default-OFF execution modes; preview cannot fall through. Execute automatically performs fresh marker-free admission before any A2F marker.
- scripts/step05-stage-a2c-once.mjs: reuse validated A2F tool/storage/daemon/base data, no duplicate base acquisition/pull; reuse original Node>=24.12 probes, npm/source gates, provenance, Mediator-first/full OFF/SIGTERM/OOM/owned cleanup and selected-ID+RepoDigest/platform rechecks. Old workflows never reactivated.
- scripts/step05-stage-a2c-evidence.mjs: bounded safe A2F error enums. NEW scripts/step05-stage-a2f-offline.test.mjs: actual-shaped safe/hostile fixtures; synthetic Docker, actual temp private IO and reused controller/barriers.

App/features/Firebase, all4 Dockerfiles/locks/base pins/deploy settings and blocked A2 flag unchanged. EXPOSE retained. All old markers/receipts/images/4 manifest proofs and Mediator57 findings18HIGH/0Critical scan preserved. Primary [HostConfig schema](https://github.com/moby/moby/blob/master/api/types/container/hostconfig.go) confirms typed map/list/bool/log/restart fields; no fresh actual Docker schema check was executed.

## Prepared marker-free admission — not live-run

Clean approved source/ancestry/code freeze; WSL root/Linux Node24.22.3, pinned Node/npm/native Docker bytes; saved4 proof hashes/C-D-E marker/source/base snapshots. Reuse root-private empty A2E Docker config without credentials/helpers. Actual all4 module/Node24 export/COPY/.dockerignore/lock/OFF static audit aggregates failures. Local Unix daemon/Linux amd64/API>=1.49; fresh physical D>=24GiB/native-ext4/Docker same-device/free/source VHD; both existing approved base IDs PLUS RepoDigest/platform. Cached-only, no pull or tag fallback.

If old exact probe still present and valid stopped, return EXACT_A2E_CLEANUP_REQUIRED and NO A2F marker. If absent, require private cleanup marker+summary+rm acknowledgement+retained absence response and fresh absence. Manual disappearance/auth/daemon error is not success. Hash snapshots rechecked before builds. READY proves passive prerequisites only; actual Node/native/package/in-image HTTP behavior cannot be read-only certified.

Source-import root/WorkingDir/readonly bind checks precede runtime. LogConfig finite one-MiB/one-file encodings and no extra remote driver; RestartPolicy=no, exact command/resource/labels remain strict. Optional missing Docker secondary map fields rely on mandatory authoritative HostConfig none+empty bindings; populated secondary fields must also be safe. Unknown/invalid field encodings STOP.

Actual execute repeats source freeze just before marker for race protection, reusing collected tool/daemon/storage admission. New A2F marker /root/.oldx-step05-stage-a2f-once-20261130; private oldx-stage-a2f namespace/oldx-a2f containers; exclusive per-resource markers. Original100min admission/20min build+cleanup reserve/8MiB build output/nonroot/none/read-only/resource bounds retained.24GiB remains admission estimate, not peak/quota guarantee. --pull=false may still allow anonymous exact-pinned BuildKit metadata/layers/locked-dependency reads; no explicit base re-pull. Timeout does not prove daemon cancellation: retain/STOP, no retry/prune.

## Actual NEW offline results

~~~text
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules --test scripts/step05-stage-a2f-offline.test.mjs
~~~

Initial78/78 PASS,exit0,21588.604261ms; actual static source gate18309.878249ms. Review added3 guards/cases (WorkingDir, complete cleanup evidence chain, duplicate fields). Only affected subset retested:

~~~text
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules --test --test-name-pattern 'cleanup|session|source working|source root writable|actual A2F readonly|read-only preflight' scripts/step05-stage-a2f-offline.test.mjs
~~~

33/33 PASS,exit0,2661.692742ms. **81 distinct NEW cases passed across runs,0fail/skip/cancel.** Node8 syntax/diff PASS. No assertion weakened/failure hidden. No old71/72/40/36/38 suites or consumed commands repeated. No Docker (even read-only), npm install, pull/build/scan/registry/SDK/Cloud/CI/paid action. Only existing saved local identity read plus source/offline testing.

|Role|Module/COPY/lock/OFF static|Modules|COPY inputs|New image/runtime|
|---|---|---:|---:|---|
|Mediator|PASS|84|92|NOT_RUN|
|Gateway|PASS|84|92|NOT_RUN|
|Backend|PASS|84|92|NOT_RUN|
|Reader|PASS|84|92|NOT_RUN|

Actual server source reviewed: GET health200 role/OFF; unbound Product503; bound requires ready+independent isBound; SIGTERM4.5s vs Docker stop6s. No server change/old HTTP test replay. Static graph audit is not installed package/native/image or hosted acceptance.

## Exact remaining blockers

1. Old stopped A2E probe cleanup remains UNKNOWN; not removed/newly inspected here. Fresh strict identity/state may have changed, must STOP on mismatch.
2. Separate cleanup consent and actual marker+rm+absence evidence required before A2F READY. Never clear any marker/private attempt.
3. Fresh host/cache/proofs/API/storage and both actual Node24 minor/uid,2 npm,4 source checks, new Mediator/conditional3 image OFF/SIGTERM/cleanup remain unverified.
4. New-image vulnerability/SBOM/raw provenance and hosted Seller–Buyer acceptance require later independent approvals; no CVE waiver/G2 PASS/Step05 DONE.

## Packet 1 — only exact stopped A2E cleanup; NOT approved/executed

Approve source commit plus exact ID 98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275 and plan SHA b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9. Permit source/native-Docker/history/local-daemon reads, immediate exact-ID proof, ONE docker container rm ID without force/volumes/stop, after-inspect proving absence,0600 evidence/new cleanup marker. Wrong/running/paused/restarting/dead/unsafe state, persistence or absence ambiguity STOP/no retry. No A2F run/new container/pull/npm/build/scan/Cloud. Local only/no infrastructure charge. Marker /root/.oldx-step05-a2e-stopped-cleanup-once-20261130; private /root/oldx-a2e-stopped-cleanup-20261130.

After separate explicit owner approval ONLY, one hash-verified WSL root command (final SHA in Issue17):

~~~bash
APPROVED_SHA='<FINAL_VERIFIED_REVIEW_SHA_FROM_ISSUE_17>'; work=$(mktemp -d /root/oldx-a2f-approved-source-XXXXXXXX) && git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work" && cd "$work" && git merge-base --is-ancestor "$APPROVED_SHA" HEAD && git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json && test -z "$(git -c core.fsmonitor=false status --porcelain)" && printf '%s  %s\n' '1a48eb6f5b8404f253890c3143956d724cd7f18d5a65e39ecdb2967ab432d4f7' 'scripts/step05-a2e-exact-stopped-cleanup-once.mjs' | sha256sum -c - && /root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules 'scripts/step05-a2e-exact-stopped-cleanup-once.mjs' --execute-exact-stopped-cleanup-once --confirm-owner-exact-stopped-id --container-id 98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275 --plan-sha256 b2da5cc6363462227242eeba4085ed789c22cb1e312b1130bfc85a9fa96460d9 --approved-source-sha "$APPROVED_SHA"
~~~

## Packet 2 — separate later A2F execution; NOT approved/executed

Only AFTER actual Packet1 REMOVED_ABSENCE_CONFIRMED. Approve corrected source once: automatic fresh marker-free cached-base preflight,2 Node24>=12 nonroot probes,2 isolated anonymous locked npm checks,4 readonly network-none source checks, ONE Mediator linux/amd64 build/full health200/Product503/OFF/SIGTERM0/OOMfalse/owned cleanup, conditional Gateway->Backend->Reader only on full predecessor PASS. Existing bases reused; no old image rebuild/pull/scan/marker reset. Local CPU/disk/internet including anonymous exact-pinned BuildKit/dependency reads only. No registry push/paid API/CI/Cloud Shell/Cloud/IAM/Firebase/Billing/deploy/production/CVE waiver. STOP first failure/no retry/prune.

Optional marker-free preview from a verified checkout: node --experimental-vm-modules scripts/step05-stage-a2f-once.mjs --preflight-read-only --approved-source-sha <final SHA>. Do not automatically chain/repeat preview before execute: execute already calls it freshly. Preview cannot certify Node/image runtime.

After separate later owner approval ONLY:

~~~bash
APPROVED_SHA='<FINAL_VERIFIED_REVIEW_SHA_FROM_ISSUE_17>'; work=$(mktemp -d /root/oldx-a2f-approved-source-XXXXXXXX) && git -c core.hooksPath=/dev/null clone --single-branch --branch security-hardening-review --depth 32 https://github.com/yasminparmar087-ops/oldx-website.git "$work" && cd "$work" && git merge-base --is-ancestor "$APPROVED_SHA" HEAD && git diff --quiet "$APPROVED_SHA" HEAD -- scripts features functions deployment package.json package-lock.json && test -z "$(git -c core.fsmonitor=false status --porcelain)" && printf '%s  %s\n' 'bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5' 'scripts/step05-stage-a2f-once.mjs' | sha256sum -c - && /root/oldx-tools/node-v24.22.3-linux-x64/bin/node --experimental-vm-modules 'scripts/step05-stage-a2f-once.mjs' --execute-a2f-once --approve-two-base-probes-and-four-source-checks --approve-locked-npm-and-mediator-first-builds --approved-source-sha "$APPROVED_SHA"
~~~

LF hashes, all imports also bound by approved Git source freeze:

- scripts/step05-four-role-candidate-support.mjs: 68366d1ac66a986972af450e1d891470d5334d109eee2f9e4166918bf7daf499
- scripts/step05-stage-a2c-session.mjs: 2eeee491755c7de5f414836b9847d77fbc08044933ed83e813b09a3a1cbf830b
- scripts/step05-stage-a2c-evidence.mjs: fc590866eee44ac947a81f8e7abd96532e619abe60bddc23ba247e1d30c4abcc
- scripts/step05-stage-a2c-once.mjs: 6fa7fd0331669109b32eac43c2cfdd5d4473a76910d0b9f0a864f3f58eefe4d5
- scripts/step05-stage-a2f-control.mjs: 5518ec286a84c5b92801a61e469041729d35c151908f3366177389ef5d9b72ef
- scripts/step05-stage-a2f-once.mjs: bf3a5216d7b43a6e8e5d81ba1cf731628095c3a0acc82660aa2ca3a5bb7550b5
- scripts/step05-a2e-exact-stopped-cleanup-once.mjs: 1a48eb6f5b8404f253890c3143956d724cd7f18d5a65e39ecdb2967ab432d4f7
- scripts/step05-stage-a2f-offline.test.mjs: ecaebb87e6a49bf5ef61567bbdb1a973fb93b5b8f9a448bf9c87e71446ad8161

Step05 ACTIVE; G2/G4/G8/security/hosted HOLD; production OFF/NO-GO;15-step sequence preserved.

## 1 Dec 2026 — full pinned-reference source correction checkpoint

Owner proof exact Builder pin PASS/saved-ID lookup NOT_FOUND, A2F marker ABSENT. New source correction covers preflight/post-marker/BOTH base create/ALL4 source checks/beforeBuild, preserving saved-ID equality, pull-never/platform/security/cleanup.30 NEW offline cases PASS, Node5 syntax/diff PASS, no old suites or live Docker/npm/build/pull/scan/Cloud. Prior owner-approved exact cleanup actually completed, do not repeat. [New receipt](OLDX_STEP05_A2F_PINNED_REFERENCE_SOURCE_RECEIPT_2026-12-01.md) records implementation/limits/ONE NEW renewed-A2F source-pinned approval; final SHA/command in Issue17. All old evidence/markers/owner dirty files retained. Step05 ACTIVE/security HOLD/production OFF.
