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

**Verification so far:** GitHub source readback has verified all 92 intended guarded COPY lines per role, checker-before-RUN sequencing and the shared audit mode. The nine new Node24 tests and actual Docker build/runtime **have NOT been executed**. Do not claim runtime success. Do not rerun the consumed A2I runner, prior successful base probes, npm setup, old scans or historical suites.

## Safe next step / approval boundary

Run only the **new focused Node24 offline tests** under the new verified HEAD from a clean checkout; no Docker/Cloud or package installation. After those pass, prepare a **distinct default-OFF A2J one-shot** using separately approved new source/runner hash, prior A2I exact receipts and identity proof, marker-free admission, 24 GiB disk gate and Mediator-first conditional roles. Preserve A2I consumed marker and original receipts, avoid wasted repeated work only where each prior proof is independently reusable. No build or production action without a separate owner approval. Security/G2/G4/G8/hosted HOLD; Production OFF/NO-GO.
