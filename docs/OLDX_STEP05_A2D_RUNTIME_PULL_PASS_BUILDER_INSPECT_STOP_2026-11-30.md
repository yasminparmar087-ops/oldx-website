# BAJUTO Step05 — A2D actual runtime pinned base PASS, builder local-inspect STOP; one private receipt classification next

Date: 2026-11-30 ~20:07 IST. Evidence: owner screenshot of ONE explicitly approved A2D local run from WSL root. Approved code `09361e6012d8112e1aa2b34f6d31d2e3ed2a714c`; docs-only local source revision `784d706253d77b368ee605721fb6f148e5455280`. Script SHA256 check printed OK. A2D was executed once; the A2D one-shot marker **has been consumed by this run** (the runner claims it before base acquisition). Do not re-execute or erase its marker.

## Actual observed output (not assistant-executed)

- `scope=oldx.stage-a2d.pinned-bases.mediator-first.v1`, `phase=PINNED_BASE_ACQUISITION`, `status=STOP_NO_RETRY`, `production=OFF`, `security=HOLD`.
- Windows native physical D storage **PASS**, `physicalFreeBytes=63692005376` (about 59 GiB), `linuxFreeBytes=996458315776`, `dockerFreeBytes=996458315776`; latest subprocess exit0 and structured Windows storage validation accepted despite `UNCLASSIFIED_STDERR` notice.
- **runtime base PASS**, `stage=COMPLETE`, `pull=COMPLETE`, pull CLI exit0/no timeout/overflow, image identity `DOCKER_VERIFIED_REPODIGEST_PLATFORM_AND_LOCAL_ID_NOT_RAW_CHILD_PROOF`; validated runtime RepoDigest `gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec`; Docker descriptor reports `application/vnd.oci.image.manifest.v1+json` (raw child independently unverified). Local immutable runtime ID saved in private receipt.
- **builder base STOP**, `stage=LOCAL_INSPECT`, `pull=SKIPPED_LOCAL_PROOF_REQUIRED`, `failure=A2C_SUBPROCESS_EXIT_NOT_ZERO`. Its canonical desired ref is `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`. Its local `docker image inspect --platform linux/amd64 <ref>` yielded nonzero, but code did NOT classify it as approved named absence. It therefore deliberately **did not attempt the builder pull**.
- All four roles `NOT_ATTEMPTED`, no Node24 probes, npm ci, source checks, build or OFF runtime test. No Grype, SBOM, registry push or Cloud operation.
- The runtime pull successfully advancing is evidence the new A2D acquisition path works at least for this exact public pinned image; it does NOT prove Node version or the final Docker application runtime.

## Source audit confirms why A2D stopped

Frozen `scripts/step05-stage-a2d-bases.mjs` lines 29–34 `absent(result,ref)`: missing cache is accepted ONLY on exit1, timeout=false, overflow=false, stdout empty or `[]`, and stderr EXACTLY one of `Error response from daemon: No such image: <ref>` / `Error: No such image: <ref>`. If it doesn't match, `record.pull='SKIPPED_LOCAL_PROOF_REQUIRED'`, `verifiedImage(result,key)` requires process exit0 and fails with `A2C_SUBPROCESS_EXIT_NOT_ZERO`. Root cause may be another known legitimate missing-image format, more than one message line, a different canonical ref, or a true daemon/platform/permissions error; **NOT YET PROVEN**. Never infer cache absence from arbitrary exit1. Historic Source Stage A build failure remains unknown.

The source runner `scripts/step05-stage-a2d-bases.mjs` line55 privately retains the exact bounded command output via `save('base-builder-local-inspect', result, true)` in `/root/oldx-stage-a2d-<attempt>/base-builder-local-inspect.json`, stored as owner-only 0600. The global marker `/root/.oldx-step05-stage-a2d-once-20261130` privately contains `scope` and `attempt`. This is already-saved evidence; **no need to run Docker inspect/pull again**.

## ONE next safe action, NOT a retry

Run one owner WSL root read-only classifier of the **existing** `base-builder-local-inspect.json` with owner-only/size/scope validation. Output ONLY:
- `code` bounded integer/null, `timeout`, `overflow`, `stdoutEmptyOrArray`;
- `exactPreviouslyAllowedMissingFormat`, `stderrLines`, safe allowlisted categories `KNOWN_MISSING_REF_VARIANT`, `NO_SUCH_OBJECT`, `NO_SUCH_IMAGE_BUT_REFERENCE_DIFFERS`, `PLATFORM_MISMATCH`, `DOCKER_API_ERROR`, `AUTH_OR_PERMISSION`, `DAEMON_ERROR`, `UNKNOWN_NONZERO`, plus marker `EXISTS`, no raw stderr/messages/paths/digests/tokens;
- previous `summary.json` status/phase must match. If cannot safely read/verify, emit `INSPECTION_STOP` without raw exceptions. Do not disclose private receipt content. Do not call Docker, GitHub, npm, Grype, SDK, registry, Cloud, modify files or images.

Once exact safe category is known, use **one consolidated source-only Codex A2E correction** (if missing-image variant proven) with NEW narrow positive/negative tests, keeping exact pinned digest and stop-on-first-failure, and **new A2E** distinct one-shot marker for next owner approval. If true non-absence error, repair underlying verified daemon/platform issue, but do not auto-pull. Reuse locally downloaded and verified immutable runtime base rather than pulling again; no cleanup of cache/historical evidence. All future actual command scopes require separate owner approval; no production/registry push/Grype/SBOM/Cloud/CVE authorization.

Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF/NO-GO.
