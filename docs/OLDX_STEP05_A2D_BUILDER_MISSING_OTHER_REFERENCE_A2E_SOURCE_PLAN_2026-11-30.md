# BAJUTO Step05 — A2D private builder inspect receipt classified MISSING_OTHER_REFERENCE; ONE consolidated A2E source repair

2026-11-30 ~20:10 IST. Owner posted SHA/owner-checked read-only Python classification of **existing** immutable A2D private `base-builder-local-inspect.json`. No new Docker/native registry/Cloud operation was run by this check.

## Observed receipt classification (strict distinction between evidence and inference)

```json
{
 "summaryVerified":true,
 "marker":"EXISTS_CONSUMED",
 "builderExitCode":1,
 "timedOut":false,
 "overflow":false,
 "stdoutEmptyOrArray":true,
 "stderrPresent":true,
 "safeCategory":"MISSING_OTHER_REFERENCE",
 "readOnly":true
}
```

What the classifier ACTUALLY proves: pre-existing builder inspect exited1, no timeout/overflow, empty or `[]` stdout and stderr contains either `No such image` or `No such object` string **without** the exact full `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54` reference. The original `absent()` required exactly `Error response from daemon: No such image: <ref>` or `Error: No such image: <ref>`, so the builder download was not attempted and the workflow STOPped. **It does not prove** which phrase matched, the named missing object or its identity, that builder is safely absent, whether platform selection contributed, or whether a new image pull would succeed. Do NOT assert that benign reference normalization is proven or use a generic `/no such/i` predicate.

Prior actual A2D run: runtime pinned Distroless repository digest `gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec` **downloaded/verified by Docker**, status PASS; builder local inspect failed before builder pull. No actual base Node version probes/npm/source checks/Mediator candidate, no new image scans. Old A2D one-shot marker `/root/.oldx-step05-stage-a2d-once-20261130` is CONSUMED and must never be erased or rerun. Earlier A2C and other consumed markers and four historical manifest proofs/Mediator Grype 57 matches/18HIGH/0Critical preserved.

Independently re-opened frozen code at `09361e6012d8112e1aa2b34f6d31d2e3ed2a714c`: `scripts/step05-stage-a2d-bases.mjs` lines29–34 exact two stderr variants, lines57–70 sole conditional pull path. Both base policy strings unchanged. Current branch before this docs-only checkpoint was `1574449276464f24a5da4efd66b66a0651e6ffdb`.

Official Docker reference:
- Image inspect platform selection may reject a locally present image when platform is unsupported (https://docs.docker.com/reference/cli/docker/image/inspect/ and https://docs.docker.com/reference/api/engine/version/v1.49/).
- Pull by exact digest is supported (https://docs.docker.com/reference/cli/docker/image/pull/), but a Docker daemon might abbreviate/normalize image references in error messages; such normalization is currently only a **hypothesis**, not a measured exact original text.

## ONE source-only consolidated next Codex task — A2E, no new live operation yet

1. Read AGENTS.md, latest Handoff, owner A2D screenshot checkpoint, this verified safe receipt category and canonical A2D source receipt. Preserve all old markers, report hashes, private evidence, Docker cache and owner's dirty/untracked files. No read of owner private stderr from Codex cloud assumed (it is on local WSL).
2. Implement **new distinct default-OFF A2E** workflow with a FRESH marker, private directory, a new explicit owner consent contract and pinned source/hash command. Reuse original A2D security/source/npm/import/build/cleanup logic and exact digest pins. DO NOT reset/re-execute A2C or A2D.
3. Precisely resolve local missing-image detection for approved *builder only* `docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54`. Support only a **finite, explicitly enumerated allowlist** of Docker's legitimate normalized familiar/full repo+digest aliases (e.g., `node@sha256:<exact approved digest>`, `docker.io/library/node@sha256:<exact approved digest>`, expected digest/tag alias when supported by reference parser). Do not use substring-only `No such image/object` as authorization to pull. Require known exit1/no timeout/overflow/empty stdout; strictly parse recognized missing-image error format with exact resolved target identity, reject extra unrelated error lines, wrong digest, other missing objects, platform/auth/daemon errors. Do NOT silently broaden error matching until source can justify each accepted alias. If the existing receipt still cannot establish the target, classify ambiguous and keep STOP, rather than risk pulling an unapproved identity.
4. Add **independent passive local image-list/RepoDigest evidence** (bounded native `docker image ls --digests --no-trunc --format` plus strict parse) tied to the same approved repository and exact pinned digest, and (if helpful) inspect by exact local ID with mandatory repo+platform validation. Distinguish absent named image from locally cached index lacking linux/amd64, daemon unreachable, request-platform unavailable, missing-other-reference; no registry call for ambiguity. Avoid relying solely on loose listing because dangling/intermediate image layers may not be named. Existing runtime cache was validated; **reuse runtime, no second runtime download** if still digest-identical.
5. Ensure only if all source/storage/historical proof/local daemon/complete canonical cache absence checks PASS may one anonymous **single exact builder digest** pull occur in next, separately approved A2E batch. Preserve 24GiB D/native ext4/Docker floor, current Node/npm/daemon pins, Docker API>=1.49, platform linux/amd64, read-only/no-network test controls, default OFF and immutable provenance. No mutable tag fallback, no credentials, and no widen of approved pull set. If actual builder image is already locally provable under a different alias, **avoid download** and use local ID with exact RepoDigest/variant/Node checks; do not retag unverified images.
6. **ONE** Mediator-first candidate attempt only after two base Node>=24.12 versions,2 locked npm checks,4 strict source/import checks PASS. Require full nonroot/health200/Product503/network-none/SIGTERM/OOM/cleanup PASS before conditional other three. Keep safe private plain logs and first exact failed stage. Do not repeat old A2C/A2D executions, historical scans or automatic manual pulls.
7. Add only NEW affected offline positive+negative tests: known exact builder reference and legitimate aliases, different-digest missing message, missing unrelated object, no-such-object generic, Docker platform error with status404, fatal multi-line mixed stderr, daemon failure, timeout, overflow, cache listing malformed, already cached verified digest, missing builder only, runtime reused, builder pull failure, stop-on-first Mediator and cleanup. No broad 40/72/36/38 tests repeated. Never weaken security gates to make a test pass.
8. Push source+AGENTS/Handoff/one receipt/Issue17; verify one SHA and produce ONE new hash-verified future owner command. **NO live Docker image pull/build/run, npm install, scan, registry, Cloud, production or risk consent** in this source-only task. If source-only evidence cannot disambiguate legitimate no-such-image alias, produce a single safe local read-only exact reference-shape discriminator as a gated optional action rather than guessing; do not ask for raw private logs or an open-ended chain.

Step05 ACTIVE/security G2/G4/G8/hosted HOLD; production OFF/NO-GO. This is NOT a new owner execution approval.

## 30 Nov 2026 — A2E source implementation checkpoint

A2D consumed; do not rerun/reset old command/marker. Distinct default-OFF A2E implemented with exact saved-target discriminator, finite aliases, independent cache/ID/platform proof and Builder-only conditional pull; no runtime re-pull.71 NEW offline cases PASS/exit0; no live Docker/npm/build/registry/scan/Cloud. Exact files, proof limitations, source hashes and ONE future approval/command in [A2E source receipt](OLDX_STEP05_STAGE_A2E_SOURCE_EXECUTION_RECEIPT_2026-11-30.md); final commit/substituted command in Issue17. Actual missing target remains UNKNOWN here; unresolved saved alias must STOP. Historical evidence preserved. Step05 ACTIVE/security HOLD/production OFF.
