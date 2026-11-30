# BAJUTO Step05 — A2C consumed, BOTH pinned base repositories not listed locally; consolidated A2D source-only plan

Observed: 2026-11-30 ~19:45 IST from owner WSL native Linux Docker **READ-ONLY** cache inventory; A2C prior STOP and current branch checkpoint `docs/OLDX_STEP05_A2C_RUNTIME_CACHED_BASE_IDENTITY_STOP_2026-11-30.md`. The owner requested rapid, accurate consolidation, no more speculative retries.

## Exact terminal output evidence (not a Docker manifest/registry response)

```json
{
 "status":"READ_ONLY_COMPLETE","marker":"EXISTS",
 "bases":[
  {"role":"runtime","localRepositoryEntries":0,"pinnedDigestListed":false,"pinnedRepoDigestVerifiedById":false,"inspectFailures":0,"classification":"REPOSITORY_NOT_LISTED"},
  {"role":"builder","localRepositoryEntries":0,"pinnedDigestListed":false,"pinnedRepoDigestVerifiedById":false,"inspectFailures":0,"classification":"REPOSITORY_NOT_LISTED"}
 ],
 "dockerPull":false,"dockerBuild":false
}
```

The inventory called local native Docker `image ls --digests --no-trunc --format '{{json .}}'` and would `image inspect <local image ID>` only for matching named repositories. Zero local repo entries means no matching **named top-level image repository** was listed; it does **NOT** prove every dangling/intermediate layer is absent or that remote digests are presently downloadable. The prior A2C `docker image inspect <runtime pinned ref>` returned nonzero, hence the approved runtime ref is currently NOT locally verifiable. No images pulled/built, no Docker image registry GET, no old scanned image touched. Both base Node versions still UNKNOWN.

**A2C marked CONSUMED:** global marker `/root/.oldx-step05-stage-a2c-once-20261129` shown EXISTS; do not remove/reset/rerun. `A2C_RUNTIME_BASE_IDENTITY_EXIT_NONZERO` occurred after marker before base probes and before all four builds. Old A2C summary and historical Step A/H2AW source, manifests, snapshots, old Mediator 57 findings /18 HIGH remain preserved.

## Frozen source pin verification (GitHub connector)

At `5c89b88e2838d0dc2a35642fd87fe097d310ba01`, `scripts/step05-four-role-package-policy.mjs`:
- RUNTIME: `gcr.io/distroless/nodejs24-debian13:nonroot@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec` ; canonical repo@digest `gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec`
- BUILDER: `node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54` ; canonical repo@digest `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`.

No automatic tag updates, no digest substitution, no remote availability claim. Docker docs: [image ls](https://docs.docker.com/reference/cli/docker/image/ls/) says default list hides intermediate and untagged images; [pull](https://docs.docker.com/reference/cli/docker/image/pull/) supports immutable digest. `--platform linux/amd64` needs correct index/child distinction: verify both approved index digest and resolved child/index platform plus local RepoDigests, no inventing identity.

## ONE consolidated next action: source-only Codex Stage A2D, not yet live consent

Make a **new distinct fail-closed default-OFF Stage A2D local-only workflow** on `security-hardening-review`, source-only now:
1. Read AGENTS, newest Handoff, old A2C source receipt and owner latest two screenshot checkpoints; explicitly preserve all consumed markers, owned historical scans/proofs, owner dirty checkout. Use starting HEAD freshly verified and don't overwrite Codex simultaneous changes.
2. Preflight BEFORE ANY pull/build: exact source/runner SHA/code freeze, Node/npm/Docker immutable native tools, Windows D: physical >=24GiB and native-ext4/Docker same-device free, old four immutable proof hashes. Verify current source package/Dockerfile base refs unchanged, repo/registry allowlist, base digest syntax/approved digest. No network until owner explicitly authorizes that A2D execution.
3. Include **at most two deliberately scoped anonymous public pinned-image downloads**: exact approved Distroless runtime and Node24 builder by `repository@sha256` on `linux/amd64`, **only when absent**, no `docker login`, no private registry, no mutable tag pull or unpinned fallback. Credential-free Docker config and localhost Unix daemon only; no secret exposure. Use bounded time and private capped logs. Distinguish registry unavailable/not found/timeout/digest mismatch/rate-limit/network; STOP and preserve evidence, do not blind retry. If a pinned digest is no longer reachable, source-only decision on immutable replacement should require owner review and new image-specific security evidence; never silently choose different tags/digests.
4. Verify BOTH local bases' ID, `RepoDigests` canonical SHA/index-child platform, linux/amd64 and no unexpected volumes/healthcheck, and run two actual nonroot, isolated Node24 numeric version probes major24/minor>=12. If verification fails STOP **before** npm/build. If no pull needed, skip downloads after local exact SHA verification; still preserve digest proof.
5. Then reuse proven A2C safe source/provenance checks + isolated anonymous locked npm, 4 readonly network-none source-import tests and EXACT real Mediator-first local Docker candidate build/200 health+503 Product OFF+nonroot/network-none/no privileges/SIGTERM0/OOM false/owned cleanup, conditionally Gateway→Backend→Reader only after full predecessor PASS. Never weaken strict storage, isolated transport, default OFF, cryptographic source guard, Node version, safe log classifier, 20min per-build / total bounded budget with cleanup reserve. Fail closed at first real error and save safe stage/category + capped private evidence, no unknown deletion or looping.
6. Preserve historical proof and marker namespaces. Use a **new never-used A2D global marker and new private evidence namespace**; do not treat the A2C consumed marker as removable. Add affected new offline tests only, including missing-both, one-present, no pulls needed, revoked/unknown digest, wrong architecture/Node, registry fail/timeout, cleanup unknown and stop-on-first-build. No older 72/36/35/38 tests repeat and **NO actual Docker pull/build or npm install now**.
7. If existing A2C code cannot safely be imported due marker or scope guards, factor/reuse source modules without disabling existing gate or editing the old marker, and with a separate fresh explicit owner A2D approval contract.
8. Commit/push source-only; update AGENTS, canonical Handoff, one receipt and Issue #17; verify remote SHA. Give owner **ONE** secure hash-verified WSL root command for next express approval; no command now that pulls. New local image IDs from successful pulls/candidates are not SBOM/Grype/registry evidence; separate later approvals for new-image scans, manifests, Cloud staging etc.

**Pragmatic alternative:** If a clean source-only review proves a smaller one-time pinned base acquisition followed by unchanged source-only A2C candidate flow is safer, propose that with a distinct valid A2D marker and an explicit single owner-approved packet. Do not needlessly rewrite working packaging/auth/runtime logic.

**User permissions:** owner approved prior A2C with *metadata* and anonymous npm reads only; this document does NOT authorize Docker pull/build or any new A2D. Require explicit future approval of exactly two pinned public pulls and A2D batch. No production, registry push/Grype/SBOM, Firebase/IAM/Cloud/billing, or CVE risk waiver.

Current Step05 ACTIVE, security G2/G4/G8/hosted HOLD, production OFF/NO-GO. Evidence status beyond source and cache check: actual Docker candidates/build/runtime remain NOT_RUN after A2C.

## 30 Nov 2026 — A2D source implementation checkpoint

A2C is CONSUMED, do not rerun old approval command or remove markers. Distinct default-OFF A2D source implemented;40 distinct NEW offline cases passed (initial38, affected31 incl2 added), no live Docker/npm/registry/build/scan/Cloud. Exact implementation, proof limits, source hashes and ONE future approval packet/command in [A2D source receipt](OLDX_STEP05_STAGE_A2D_SOURCE_EXECUTION_RECEIPT_2026-11-30.md). Final verified commit/fully substituted command in Issue17. All historical evidence retained. Step05 ACTIVE/security HOLD/production OFF.
