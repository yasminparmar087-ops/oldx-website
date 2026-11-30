# BAJUTO Step05 — Cross-source READ-ONLY verification gap analysis AFTER 22/22 actual audit

Date: 2026-11-30 ~21:05 IST. This is a source-only/read-only independent review of **already observed** A2E Docker evidence; no execution, image pull, build, source test, npm, Cloud or container mutation. Approved frozen code `e19abeeb3dd955c45c1e37bb38cee7f58fd0db43`; security-hardening-review head before this docs-only checkpoint `aa2f5abedb3b913818c890389efdc8c1ac20f8b8`.

## Owner's actual final 22-point read-only audit

```json
{
 "audit":"BAJUTO_22_POINT_READ_ONLY",
 "historyVerified":true,
 "marker":"EXISTS_CONSUMED",
 "checksPerInspect":22,
 "verifiedSavedInspects":2,
 "failedChecks":[],
 "portBindingsShape":"EMPTY_OBJECT",
 "bindsShape":"NULL",
 "possibleEmptyObjectFalseStop":true,
 "baseImages":"HISTORIC_DOCKER_IDENTITY_PASS",
 "savedStorageAbove24GiB":true,
 "ownedContainer":"PRESENT_NOT_RUNNING",
 "cleanup":"UNKNOWN",
 "cleanupFailure":"A2C_ISOLATION_UNKNOWN",
 "dockerWrites":false
}
```

The prior independent 13-predicate verification found **NO_PORT_BINDINGS** as the only failing original test in the first and last inspected same-owned container. Thus combined with this 22-point audit, the original `!h.PortBindings` is a **PROVEN false negative** for Docker's observed `HostConfig.PortBindings={}`, not a measured exposure. `NetworkSettings.Ports` map was semantically empty/no host bindings, `PublishAllPorts` false/null, `NetworkMode=none`, `ReadonlyRootfs=true`, UID65532, dropped caps, no-new-privileges, resource limits and source/owner labels all passed the audited checks. The original A2E attempted Node version probe was NOT completed; the container is still STOPPED and cleanup did NOT run.

Docker official reference states `EXPOSE 8080` (present in all four Dockerfiles) is a metadata declaration and does **not** publish host ports. Publication requires explicit Docker `--publish` / `--publish-all`. Therefore do NOT “fix” this false STOP by removing EXPOSE or weakening network isolation. Sources: https://docs.docker.com/reference/dockerfile and https://docs.docker.com/get-started/docker-concepts/running-containers/publishing-ports/ ; Docker none driver https://docs.docker.com/engine/network/drivers/none/ .

## Additional repository sources independently reopened and reviewed

At frozen SHA: `AGENTS.md`; full repository source tree listing (~1513 entries); `scripts/step05-stage-a2c-once.mjs`, `-session.mjs`, `-preflight.mjs`, `-subprocess-contract.mjs`, `-windows-storage.mjs`, `-evidence.mjs`, `scripts/step05-four-role-candidate-support.mjs`, `-packaging.mjs`, `-source-audit.mjs`, `-package-tree.mjs`, `-build-guard.mjs`, `-image-import-check.mjs`, `-package-policy.mjs`; `scripts/step05-stage-a2e-bases.mjs`; all four `deployment/four-role/Dockerfile.*`, mediator per-Dockerfile .dockerignore, `functions/staging-marketplace/four-role/server.mjs` and role entrypoints, `scripts/step05-stage-a2c-runtime.test.mjs` (synthetic Docker transport). Source cross-review not a rerun of previous 71/72/40/36 tests.

### Confirmed code fault and secondary *candidate* faults to proactively test in ONE source-only A2F repair

1. **PROVEN**: `verifyContainer()` in `scripts/step05-four-role-candidate-support.mjs` uses `!h.PortBindings`. JavaScript treats `{}` as truthy; actual safe Docker inspect provided `PortBindings:{}`; old tests in `scripts/step05-stage-a2c-runtime.test.mjs` use fixture `PortBindings:null`, masking this platform serialization difference. Replace with strict **type-aware semantic empty map** test accepting null/undefined or **empty plain object only**, and prohibit nonempty bindings, `PublishAllPorts=true`, and nonempty published `NetworkSettings.Ports`. Do not accept arbitrary truthy or empty strings/arrays as maps. Preserve `--network none`, ownership, nonroot, no mounts, readonly, caps and limits.
2. **Related risk, NOT observed fault**: `!h.Binds` is similarly truthiness-sensitive, but actual saved Node probe had `Binds:null` and passed. `A2CSession.inspect()` source-import branch compares `JSON.stringify(s.HostConfig.Binds)===JSON.stringify([expected.mount+':/app:ro'])`. At the later **unexecuted** four source probes, Docker may normalize bind option strings; check strict equivalent semantics with positive and negative synthetic actual-shaped fixtures. Must still reject extra binds, different source/destination, writeable mounts, symlink/path drift.
3. **Cleanup trap**: `A2CSession.container()` in `scripts/step05-stage-a2c-session.mjs` calls the same `inspect() -> verifyContainer()` during failure cleanup, before permitted owned `rm`. The same benign PortBindings serialization prevented identification and cleanup (actual receipt `cleanupFailure=A2C_ISOLATION_UNKNOWN`). In A2F make cleanup's authorized ownership/identity checks independent of *non-security-impacting encoding shapes*, but do not use broad cleanup bypass or remove any container by name alone. This requires actual **separate owner approval** for one exact owned stopped container; no cleanup command included here.
4. **Later stages unknown not necessarily bugs**: actual runtime and builder Node24 minor and uid/gid require starting isolated containers; 2 locked anonymous npm materializations need controlled writes/network; 4 imports need isolated container or in-image RUN; Mediator and remaining 3 Dockerfiles need actual image builds and OFF HTTP/SIGTERM tests. No pure read-only command can assert these PASS. Four Dockerfiles set `USER 65532:65532`, build-time `RUN --network=none`, `STOPSIGNAL SIGTERM`, entrypoint Node and `EXPOSE 8080`; the source audit checks COPY, .dockerignore and package-lock immutable dependencies, but is not a real Docker build.
5. **Possible future serialization/transport sources to test together**: actual `HostConfig.LogConfig.Config` string fields, `SecurityOpt` value formats, `RestartPolicy`, `Config.Cmd`/Entrypoint, `Mounts`/NetworkSettings.Ports shape, JSON-only Node stdout vs stderr warnings, `Docker image inspect` linux/amd64 & index-vs-selected ID, Dockerfile COPY closure, missing-image canonical aliases, OFF HTTP 200/503 and cleanup/stop acknowledgment. Distinguish previously validated shapes (Node probe 22pt) from **not yet seen** source-container and candidate runtime inspect. Test **new/affected** cases only, not old broad suites.
6. **Static checks**: `docker buildx build --check` can lint Dockerfile but does not execute RUN or prove npm/Node/HTTP behavior; it may initialize BuildKit/access image metadata depending on environment, so do NOT call it automatically as a “zero side-effect” read-only test. Prefer a source-only Dockerfile/COPY graph review and focused offline fixtures now. Docker docs: https://docs.docker.com/build/checks/ .

## Minimal remaining READ-ONLY tasks — don't run broad repeated WSL commands

A. **Already complete**: two saved+current exactly-owned Docker inspect and 22/22 semantic checks; base Docker identity proof; D: physical/storage pass at prior time; original false-stop cause. **No more local Docker probes needed just to diagnose this STOP.**

B. **ONE source-only static cross-check (next):** ask Codex to review all inspect assumptions and add **changed-only** negative/positive fixtures drawn from the actual observed shape (`PortBindings:{}`, `Binds:null`, safe NetworkSettings.Ports), source-mount branch, cleanup ownership, Dockerfile/COPY package closure; report exact file paths, changed tests and hazards. No live Docker/pull/build/npm/registry/Cloud.

C. **One immediate-before-cleanup guarded read-only identity recheck**, then **separately owner-approved** exact-ID, exact A2E attempt/scope/role/image/paused-state cleanup; after removal verify absence and preserve evidence. This is a bounded mutation, not read-only. Do NOT give or perform cleanup without owner approval and an implementation-specific receipt.

D. **Right before next distinct A2F run** recapture *fresh* passive Windows physical D/native Docker free, image ID/RepoDigest/platform, daemon/API, old proofs/markers and clean source hash; this belongs in a new **dry-run preflight** that does NOT consume an A2F marker. Old 59GiB is not a promise of future free space. No rerun of old A2C/A2D/A2E commands.

E. **Once above is clear and a new express approval granted**, the first truly needed MUTATING verification is the Node24 base probe, locked npm/source checks, Mediator-first Docker image build/OFF smoke. It cannot be replaced by a read-only audit. Only full Mediator pass authorizes remaining three roles.

No production/Cloud/GCP/Firebase/registry push/Grype/SBOM/scan/CVE waiver authorized. Security G2/G4/G8/hosted HOLD. Step05 ACTIVE, production OFF/NO-GO.

## One consolidated Codex source-only instruction

Prepare distinct A2F reliability repair: fix strict semantic empty-PortBindings AND host-port-network proofs, audit Binds/source mount normalization and other inspect gates together, source test with actual-shaped safe and malicious Docker JSON, retain safe first-failure receipt and exact owner-scope cleanup plans, add a marker-free passive static preflight contract for future builds, preserve consumed A2E/A2D/A2C markers, old pinned bases/scan/proofs and user dirty files. No live pulls/builds/npm; do not create new mutable resources; update AGENTS/Handoff/receipt/Issue17; return verified SHA, changed-only offline tests, ONE separate stopped-probe cleanup approval packet and (later) ONE distinct A2F execution approval packet. Only offer execution after cleanup safely proven and new explicit approvals. If source review reveals multiple issues, batch related fixes with focused tests rather than incremental reattempts.

## 30 Nov 2026 — consolidated A2F source repair checkpoint

Proven empty PortBindings false STOP repaired;81 NEW distinct offline cases PASS (initial78, affected33 incl3 added), actual all4 static gate PASS84 modules/92 COPY inputs each. No live Docker/npm/build/pull/scan/Cloud. Exact stopped A2E cleanup still UNKNOWN. [A2F receipt](OLDX_STEP05_STAGE_A2F_SOURCE_REPAIR_RECEIPT_2026-11-30.md) records fixes, immutable tuple, marker-free preflight, TWO separate unapproved packets and hashes; final SHA/commands in Issue17. Historical evidence/markers and owner dirty files intact. Step05 ACTIVE/security HOLD/production OFF.
