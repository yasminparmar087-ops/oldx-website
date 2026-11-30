# BAJUTO Step05 — A2F marker-free subprocess classifier isolates BASE_BUILDER; compare immutable builder ID vs canonical RepoDigest (2026-12-01)

Owner WSL screenshot on 2026-12-01 00:03 IST from downloaded `a2f_marker_free_stage_diagnostic.mjs`, **read-only with no files or Docker writes**. The diagnostic itself was verified to run successfully from extracted Downloads subfolder:

```
/mnt/c/Users/Yasmin Parmar/Downloads/a2f_marker_free_stage_diagnostic/a2f_marker_free_stage_diagnostic.mjs
```

Owner safe JSON findings:
- `check=A2F_PREMARKER_SUBPROCESS_READ_ONLY`
- `marker=ABSENT` for new A2F one-shot marker.
- `RUNNER_SHA=PASS` matching source clones2; `GIT_SOURCE_AND_LOCAL_TOOLS=PASS`; `SAVED_A2E_HISTORY=PASS`.
- `DOCKER_CONTEXT=PASS`, `DOCKER_INFO=PASS`, `DOCKER_API_VERSION=PASS`, `WINDOWS_D_STORAGE=PASS`.
- `BASE_RUNTIME=PASS`.
- **`BASE_BUILDER=FAIL` with exact safe code `A2C_SUBPROCESS_EXIT_NOT_ZERO`, `exitCode=1`, no timeout/overflow**.
- `REMOVED_CONTAINER_ABSENCE=PASS`, exitCode1 expected, recognized exact absence proof for earlier owner-approved A2E cleanup target; `SAVED_CLEANUP_RECEIPT=PASS`.
- `failedStages=['BASE_BUILDER']`, `dockerWrites=false`, `filesWritten=false`.

**Meaning:** original owner A2F STOP was in the **marker-free preflight** as previously suspected; now unambiguously specific to `docker image inspect --platform linux/amd64 <historically pinned builder local image ID>` (source `scripts/step05-stage-a2f-control.mjs` line79). Previously A2E downloaded the approved builder digest and Docker-verified RepoDigest/platform/selected ID; current local inspect by saved ID returned exit1. It is **not proven** that the builder content was deleted: possible alias/index-vs-platform local ID issue, missing selected platform, cache disappearance or local daemon state shift. Runtime canonical digest has remained inspectable, cleanup absence remains sound. All four candidate Docker images/runtime still NOT_RUN. **No A2F marker consumed**, but do not rerun the opaque A2F execution command.

Official Docker docs: https://docs.docker.com/reference/cli/docker/image/inspect/ says `--platform` may return error if image/server cannot furnish the requested platform. https://docs.docker.com/reference/api/engine/version/v1.49/ confirms explicit platform caches and 404 on unavailable variant. No unapproved image pulls/retags/builds, no reliance on mutable tags.

## One targeted safe read-only local comparison — no new build, no pull, no old one-shot replay

Use saved root-only A2E marker and `summary.json` to obtain exact builder saved local `sha256:<64>` and verify `preflight.baseAcquisition.builder.repositoryDigest` equals approved immutable `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`. Without any mutation, inspect four combinations over native Unix-socket Docker API, each once:
1. Saved local ID **with** `--platform linux/amd64` (expected known failure; repetition is only one targeted comparison, not rerunning build);
2. Same ID **without** `--platform`;
3. Canonical approved immutable `repository@sha256` **with** platform;
4. Same canonical ref without platform.

Report only bounded exit code, safe error category, selected platform from JSON, whether ID matches saved ID, and exact RepoDigest present. No raw stderr, local paths/IDs/env; no tag pull/registry, no Docker create/rm. This discriminates platform mismatch vs ID-resolution mismatch vs cache loss; if all4 pass now, mark transient and investigate daemon state drift without blind retry.

If any canonical reference produces different ID or wrong platform, leave STOP and investigate exact-image provenance; do **not** bypass image identity. Source-only future fix should use repoDigest+selected image ID verification *together*, with focused negative tests and named stage errors before executing new A2F run. Keep source/old proof inventory and cleanup receipt unchanged.

**Code basis checked:** `cde0e7d44507fbf44bc75ba054c7236e35289c95`; exact A2F control line79 loops runtime then builder, calls `verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',history.bases[key].id]),key,history.bases[key].id)`. Actual failure raised by `validateProcessCompletion` when subprocess exit nonzero. No other steps from original A2F preflight remain to guess: diagnostic identified first and only failing stage. No changes to source, no old tests replayed.

Current Step05 ACTIVE, security G2/G4/G8/hosted HOLD, production OFF/NO-GO. This is a read-only investigation, not approval for any build/pull/scan/Cloud mutation.
