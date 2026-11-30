# BAJUTO Step05 — 1 Dec 2026 actual proof: pinned Builder reference PASS, saved image ID lookup NOT_FOUND; fix whole downstream ID-reference dependency before A2G

Owner actual screenshot at 2026-12-01 ~00:13 IST, following prior one-shot A2F marker-free stage check. WSL Root ran **READ-ONLY** local pinned builder comparison using immutable private A2E marker/summary. It did not pull, create, run, delete, tag or build images. The terminal returned:

```json
{
  "check":"BAJUTO_BUILDER_ONLY_READ_ONLY","a2fMarker":"ABSENT","savedBuilderPinVerified":true,
  "results":[
    {"check":"SAVED_ID_NO_PLATFORM","exitCode":1,"errorClass":"NOT_FOUND"},
    {"check":"PINNED_REF_AMD64","exitCode":0,"idMatchesSaved":true,"linuxAmd64":true,"pinnedRepoDigest":true}
  ],
  "dockerWrites":false
}
```

**Verified inference:** the exact approved builder OCI repository digest `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54` is **available in the same local Docker daemon** via name/digest and selects the saved immutable image ID under `linux/amd64`, with the exact approved RepoDigest present. In contrast, the same daemon cannot resolve the historical image ID as a direct `docker image inspect` input even without `--platform`. It is not proved *why* Docker's image-store resolver behaves that way (e.g., containerd index/manifest representation vs CLI/API behavior), only that exact-digest resolution works and direct ID fails. No new download is currently necessary or authorized.

## Source-wide **downstream** blocker audit (important: preflight-only patch is insufficient)

Independently reopened immutable approved source `cde0e7d44507fbf44bc75ba054c7236e35289c95`:

1. `scripts/step05-stage-a2f-control.mjs:79` currently does `image inspect --platform linux/amd64 history.bases[key].id` for both bases. Runtime ID worked; **Builder ID fails**, producing `A2C_SUBPROCESS_EXIT_NOT_ZERO` in marker-free preflight. A2F one-shot marker remains ABSENT in owner screenshot.
2. `scripts/step05-stage-a2c-once.mjs:86-90`: when `usesById` is true (A2F), the post-marker base-identity recheck again performs `image inspect --platform linux/amd64 summary.preflight.baseAcquisition[name].id` and will hit **same Builder failure** even if preflight alone is fixed. If passed, the code **uses `image:id`** for the base Node probe: `session.container({image:id,...})`.
3. `scripts/step05-stage-a2c-session.mjs:45-61`: `session.container` requires `image` to be `sha256:<64>` and passes `docker create --pull=never ... image`. Since current daemon cannot resolve Builder by the same ID for image inspect, **Docker create by that ID is a clear untested risk** and could consume another one-shot container marker before its failure. Do NOT claim a create failure has been observed.
4. `scripts/step05-stage-a2c-once.mjs:103-116`: each role's `beforeBuild` repeats `image inspect --platform linux/amd64 bases[name].id`, so a preflight-only alias adjustment causes another stop before Mediator. `scripts/step05-stage-a2c-once.mjs:105` uses the runtime ID for all four source-import containers, even though runtime ID currently resolves. Review these code paths together, preserving local image ID as the **expected immutable identity** for container inspector.
5. `scripts/step05-stage-a2e-bases.mjs:24-27` already supports `verifyA2EImage(result,key,expectedId)` on exact pinned RepoDigest and ensures returned `proof.id===expectedId`. The existing `A2D_BASES.builder.ref` is already the approved canonical digest, so a **reference-based lookup with digest, linux/amd64 and strict saved-ID equality** can be implemented without any mutable tag, new registry call, retag or weakening cryptographic identity.

Official Docker references: `image inspect --platform` accepts image references but errors if variant cannot be resolved (https://docs.docker.com/reference/cli/docker/image/inspect/); `docker container create --pull=never` disables implicit image downloads and fails if local image unavailable (https://docs.docker.com/reference/cli/docker/container/create/); `image ls` documents repository@digest references (https://docs.docker.com/reference/cli/docker/image/ls/). The internal reason for ID lookup failure is not proven, but exact pin/digest success is.

## ONE consolidated source-only A2G repair before the next owner execution

- **NO** extra host diagnostics solely for the proven issue. Do NOT rerun A2F, reset A2F/A2E/A2D/A2C/cleanup markers, pull base images, prune/tag, start Node containers, build/scan/deploy/Cloud/registry.
- At a fresh GitHub HEAD on `security-hardening-review`, refactor the **entire** A2F/A2G identity pipeline **before new one-shot marker**: use only the two immutable approved `A2D_BASES.runtime.ref` and `.builder.ref` for Docker `image inspect --platform linux/amd64`; separately validate exact `RepoDigests`, `Os`, `Architecture`, and immutable returned `Id` against *previously verified private saved ID*. Return a typed pair `{dockerLookupRef,expectedImageId}` instead of conflating an immutable Docker reference with an image identity. Never permit mutable tags, other digests or auto-pull.
- For **base Node probe container creation** use the exact approved pinned `dockerLookupRef` only after verifying its current local identity and `--pull=never`. Preserve the expected saved local ID for `docker inspect <container>` ownership/image validation and all security/cleanup checks. Do not change candidate-built image reference policy globally; locally built images may continue using local IDs if supported. Consider preserving the already-working runtime ID path for minimal change while consistently verifying canonical digest.
- For **source-import containers** use the already-verified runtime immutable identity/reference, with no accidental network or writable mount; check all four probes and pre-build rechecks use the canonical pinned base ref and compare the saved ID. Keep Mediator FIRST stop-on-first-failure, OFF health200/Product503, SIGTERM and exact owned cleanup.
- Add only **NEW focused offline injected Docker-transport tests**: saved ID lookup nonzero while exact pinned ref inspect PASS matching ID/digest/platform; changed ID or alternate digest FAIL; wrong arch FAIL; `docker create --pull=never` uses only allowlisted pinned ref and inspects resulting container image ID against saved ID; beforeBuild recheck uses pinned ref, no fallback; source-import role checks; unknown image/store, permission, daemon/API failure, failure/cleanup fail closed. Preserve source-only 81 prior test evidence without rerun.
- New source commit, AGENTS.md/Handoff/receipt/Issue17, one SHA-pinned new execution approval packet. A2F marker is absent and nothing from the prior permitted A2F run was consumed, but new **changed code** requires a **separate, explicit** owner approval with pinned new SHA. A2G separate marker/scope or explicitly renewed source-pinned A2F permitted only after comprehensive source audit and owner's fresh consent.
- No actual Node24 runtime/builder version probe has passed yet, no npm/source import test, no Mediator or other new candidate image built. New-image CVE scan, hosted staging, G2/G4/G8 HOLD and production OFF remain unchanged.

Current: **Step05 ACTIVE / security HOLD / production OFF**. This file records owner-supplied evidence and source-only recommendation, not execution or live image acceptance.

## 1 Dec 2026 — full pinned-reference source correction checkpoint

Owner proof exact Builder pin PASS/saved-ID lookup NOT_FOUND, A2F marker ABSENT. New source correction covers preflight/post-marker/BOTH base create/ALL4 source checks/beforeBuild, preserving saved-ID equality, pull-never/platform/security/cleanup.30 NEW offline cases PASS, Node5 syntax/diff PASS, no old suites or live Docker/npm/build/pull/scan/Cloud. Prior owner-approved exact cleanup actually completed, do not repeat. [New receipt](OLDX_STEP05_A2F_PINNED_REFERENCE_SOURCE_RECEIPT_2026-12-01.md) records implementation/limits/ONE NEW renewed-A2F source-pinned approval; final SHA/command in Issue17. All old evidence/markers/owner dirty files retained. Step05 ACTIVE/security HOLD/production OFF.
