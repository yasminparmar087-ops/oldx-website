# Step 05 — A2I Mediator missing checker after COPY: A2J source-only permission repair

## Confirmed owner-host evidence

On 2 December 2026 (IST), owner extracted the **saved** A2I `mediator-BUILD` command receipt read-only. It showed `exitCode:1`, `timedOut:false`, `overflow:false`, `MODULE_NOT_FOUND` at `Dockerfile.mediator:104`:

```
Error: Cannot find module '/app/scripts/step05-four-role-image-import-check.mjs'
```

The error was thrown while executing the **gate's own Node CLI entrypoint** in the unlaunched candidate image, *not* from a missing Firebase npm package. The A2I summary reported both cached Node probes PASS/REMOVED, both dependency preparations exit 0, all four source import checks PASS/REMOVED, Mediator Docker build FAIL, later three builds NOT ATTEMPTED. `A2I` is `STOP_NO_RETRY` with consumed marker; never repeat it.

## Source analysis: what is and is not proven

GitHub source at the failed SHA `59b457db1c0c6756e8717b6425dcc06a2c0a88cd` already had the checker on **Dockerfile mediator line 98**, earlier than `USER 65532:65532` and `RUN --network=none ...` on line 104. `Dockerfile.mediator.dockerignore` explicitly whitelisted this file, and `BUILD_CHECKS` included it in the source context. Thus *adding an npm dependency or a duplicate checker COPY* is not supported by the evidence. The exact on-image file and ancestor directory modes were not available from the failed image's filesystem, so **nontraversable COPY-created parent directories remain a strong hypothesis, not an owner-host confirmed filesystem diagnosis**.

Every application/COPY input previously used `COPY --chown=65532:65532 --chmod=0444`. BuildKit may apply `--chmod` to newly created destination ancestor directories, in which case `0444` removes the execute/search bit needed by nonroot UID 65532 to traverse `/app/scripts`. Moby BuildKit issue [#6801](https://github.com/moby/buildkit/issues/6801) describes differing parent directory modes under COPY --chmod. Under this environment, Node's `MODULE_NOT_FOUND` for a copied entrypoint is consistent with (but does not conclusively prove) an inaccessible parent directory.

## Minimal source-only repair

- Four `deployment/four-role/Dockerfile.{mediator,gateway,backend,reader}` files: change only the 92 guarded application `COPY --chown=65532:65532 --chmod=0444` commands per role to `--chmod=0555`. This keeps **zero write permission for owner/group/world** and permits directory traversal (read + search) under both standalone BuildKit and Docker daemon behavior. The final `USER 65532:65532`, `RUN --network=none`, OFF flag, fixed base digests and app imports remain unchanged. The execute bit on regular copied files is a deliberate compatibility trade-off; these files remain nonwritable and no shell/network/deployment permission is added.
- `scripts/step05-four-role-source-audit.mjs`: update the exact permitted COPY mode from `0444` to `0555` only. Original ownership, path allowlist, closure/case and source audit boundaries remain in place.
- Add `scripts/step05-stage-a2j-copy-traversal.test.mjs`: nine new focused Node test cases (two per role plus shared audit), checking 92 guarded readonly/traversable COPY lines, exact checker COPY before nonroot, network-none gate, Dockerignore allowlisting and audit invariant.

## Offline verification

The nine committed COPY traversal checks passed on Node 24.22.3 at verified starting SHA `8d0913846e1894adedd97db7b17e3852e9eb8329`. An unprivileged Linux process (UID 1001) ran the same Node 24.22.3 executable against a temporary checker file. With its existing parent set to `0444` the CLI returned `MODULE_NOT_FOUND`, exit 1. Changing only the parent to `0555` loaded the file, exit 0. This confirms the permission mechanism. The actual failed image's directory modes, Docker worker behavior and corrected image runtime remain unverified. [BuildKit upstream report](https://github.com/moby/buildkit/issues/6801)

## A2J continuation and approval

A2J defaults OFF with a separate scope and marker `/root/.oldx-step05-stage-a2j-once-20261202`. Its read-only `--review-a2i-evidence` mode validates the original consumed A2I marker, exact approved revision `59b457db1c0c6756e8717b6425dcc06a2c0a88cd`, Mediator STOP and no subsequent role attempt, exact bounded failure receipt, and both saved base probes. It prints only status, the original summary hash and the private bundle digest. Check the summary hash against the retained A2I output and keep the bundle digest private. Owner-host compatibility with the private records remains pending.

One separate A2J approval must bind the clean published source, runner hash and reviewed private A2I evidence digest. Marker-free admission revalidates earlier proofs and A2H Builder cleanup against their original source binding, checks clean source and pinned tools, 24 GiB physical and native storage, exact immutable linux/amd64 cached image IDs and current exact-ID absence for the old base-probe containers. A2J reuses only the verified Node base results after validating the saved nonroot logs, stopped isolation, exact removal and current immutable image identity. It prepares fresh locked dependencies because the old installed trees have no independently pinned content digest. The four source-import checks run against fresh contexts for the new revision and COPY policy. Mediator builds and runs OFF first. Each later role requires its predecessor's complete UID/isolation, health 200, Product 503, SIGTERM exit 0 and exact cleanup PASS. First failure stops. All historical receipts and markers remain intact.

Six new focused A2J continuation tests passed, covering evidence binding, unsafe cleanup proof, the exact saved build error, and separate default-OFF approval. Only these and the nine A2J COPY tests ran. No Docker, npm installation, build, Cloud, IAM, Firebase, CI, deployment or production operation ran.

Runner SHA-256 `40d5bb23689dc380ef8318f4d51af436325afb9f6faa45ab15bba1a4830184c1`. The one future guarded owner execution packet is published on [Issue #17](https://github.com/yasminparmar087-ops/oldx-website/issues/17). Step 05 ACTIVE. Security/G2/G4/G8/hosted HOLD. Production OFF/NO-GO.
