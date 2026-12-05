# Task 37 — A4A source-only websocket-driver remediation execution handoff (2026-12-05)

Owner said "ok aagal vadho" to the remediation proposal; source-only changes/tests authorized. No new Cloud Build, pull of obsolete candidates, deployment, IAM, secrets or Product/Production enablement authorized. A3V hosted PASS, A3X six effective Invoker PASS, A3Y build SUCCESS, A3Z signed PASS 3/3 and completed Mediator scan remain durable historical evidence; do not repeat. Critical GHSA-v36f-rjg3-3v46 in websocket-driver 0.7.5 (Mediator actual) plus four High findings. Backend lock also pins 0.7.5; its actual scan incomplete. Latest verified upstream npm candidate 0.8.3 (release tag Dec 1, npm published Dec 3); new Dec 4 advisories CVE-2026-144302 and CVE-2026-144303 require 0.8.3. Firebase Admin upstream Dec 3 commit 81e6428 bumped 0.7.5 -> 0.8.3, useful compatibility signal, not our test. Sources https://www.npmjs.com/package/websocket-driver?activeTab=versions ; https://github.com/faye/websocket-driver-node/releases/tag/0.8.3 ; https://github.com/firebase/firebase-admin-node/commits ; https://advisories.gitlab.com/npm/websocket-driver/CVE-2026-144302/ ; https://advisories.gitlab.com/npm/websocket-driver/CVE-2026-144303/ . Debian security package 3.5.10-1~deb13u1 available, but exact patched Distroless image and its signed amd64 digest/package contents unverified. No tag swap or unverified base update. Do not block npm fix on base availability. No weakening common sourceRevision verifier.

## Single local Codex task
Work ONLY yasminparmar087-ops/oldx-website branch security-hardening-review, non-root, clean isolated worktree if needed. Read AGENTS.md, current handoff, this document and prior A3Z critical remediation note. Start at latest remote verified checkpoint; stop if unrelated dirty changes, no force/reset. Compare current role inputs to b1168587a1e939f60b17de9ba5624e369b539676, investigate any material drift.
1. In deployment/four-role/{mediator,backend}/package.json preserve every existing field/override, add exact top-level overrides.websocket-driver = "0.8.3". Verify npm registry metadata and release integrity for 0.8.3; check applicable advisories including Dec 4 and any later known issue; if new security evidence contradicts candidate stop and report.
2. With existing trusted Node24/npm tooling, regenerate only corresponding package-lock.json files using npm install --package-lock-only --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org (isolated npm config/cache if necessary, no credentials in output). No manually invented integrity or broad npm audit fix. Keep existing package locks; compare exact changed entries, reject unrelated churn or weaker overrides. Ensure every websocket-driver entry is 0.8.3 and registry/integrity valid. Do not change gateway/reader locks, application code or base digest in this batch.
3. In isolated temporary directories run npm ci with same flags as exact Dockerfiles (mediator omit dev + optional; backend omit dev only; both ignore-scripts, no-audit/no-fund). Verify installed versions and existing SDK import contract, relevant package-tree/packaging/source tests and focused benign websocket interoperability with faye-websocket if feasible. Discover exact existing test files from repo, no broad suite, no exploit payloads, no real cloud calls; run with no credentials and offline runtime tests after downloads. Record command, exit status and test counts; if tests cannot run do not claim PASS or publish changed manifests. Verify lock/source diff and source policy. No Docker build.
4. Only after source tests pass, commit four intended package files plus minimal actual evidence/handoff documentation, push to security-hardening-review, verify remote SHA and report exact changed paths, resolved versions, focused tests, any blockers. No main. If failure keep original evidence, report exact stderr sanitized, no automatic broad retry. Do not invoke gcloud, deploy, create secrets or read owner-root private data.
5. Read-only official upstream base investigation may run independently; report whether exact signed patched Linux/amd64 child and package content are established. No pull/build/base changes here. Future coherent four-image build requires separate approval, new exact context pins and trusted build recipe. Product/Production OFF; Step05 ACTIVE/HOLD. 

This task is a prepared handoff, not executed. This chat has GitHub contents access but no access to owner npm runtime; actual lock generation/tests must occur in existing local Codex environment. No package changes, builds or deployment made in this turn.

## Actual source verification

Started from remote review checkpoint `5e30957cfca1de19a60b1575133c195be486c5e7`. Comparison to `b1168587a1e939f60b17de9ba5624e369b539676` found later build-request and worker-key additions under `deployment/four-role`. The role manifests, locks, Dockerfiles, application source and packaging checks showed no intervening drift.

Both manifests add the exact `websocket-driver` override `0.8.3` and preserve all existing overrides. Each lock changes two entries. `websocket-driver` moves from `0.7.5` to `0.8.3` and its required `websocket-extensions` moves from `0.1.4` to `0.3.0`. `faye-websocket` remains `0.11.4`. Both locks match official registry metadata for the driver. The downloaded tarball matched its published SHA-512. The reviewed advisory ranges, including CVE-2026-144302 and CVE-2026-144303, support the candidate. [Registry metadata](https://registry.npmjs.org/websocket-driver/0.8.3) · [Upstream release](https://github.com/faye/websocket-driver-node/releases/tag/0.8.3) · [GitHub advisories](https://github.com/advisories?query=ecosystem%3Anpm+affects%3Awebsocket-driver) · [CVE-2026-144302](https://osv.dev/vulnerability/CVE-2026-144302) · [CVE-2026-144303](https://osv.dev/vulnerability/CVE-2026-144303)

Node `24.22.3` ran on Linux amd64. npm was absent from PATH, so official npm `11.9.0` was downloaded to a temporary directory and checked against its registry SHA-512. `npm install --package-lock-only --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org` exited 0 for both roles. An unchanged-manifest control reproduced every unrelated npm rewrite, including Firebase optional metadata and pruning. The final locks retain the original entries and ordering outside the two npm-generated WebSocket entries.

| Verification | Result |
| --- | --- |
| Mediator `npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund` | Exit 0, 170 packages |
| Backend `npm ci --omit=dev --ignore-scripts --no-audit --no-fund` | Exit 0, 181 packages |
| Existing source graph and package failure tests | 2 passed |
| Existing prepared Docker context, production dependency tree and guarded import tests | 2 passed, 84 source imports per role, 2 Mediator and 5 Backend SDK imports |
| Temporary `websocket.test.cjs` | 2 passed, exact installed versions and a single driver copy per role, loopback handshake, text echo and normal close |
| `git diff --check` | Exit 0 |

The focused run exited 0 with 6 passed and 0 failed. It used an empty credential environment and the repository offline guard for SDK imports. Command from the repository root, with `stage` pointing to the isolated temporary directory containing both installs and the loopback fixture:

```sh
env -i PATH="$PATH" HOME="$stage" OLDX_OFFLINE_DEPENDENCY_ROOT="$stage" \
  node --experimental-vm-modules --test \
  --test-name-pattern='four-role actual V8|packaged dependency failures|^(mediator|backend): prepared|faye-websocket loopback' \
  scripts/step05-four-role-consolidated-repair.test.mjs "$stage/websocket.test.cjs"
```

Debian lists OpenSSL `3.5.10-1~deb13u1` in trixie-security. The exact signed patched Distroless Linux/amd64 child digest and its package contents remain unverified. Image-level disposition remains HOLD. Product and Production are OFF. [Debian security tracker](https://security-tracker.debian.org/tracker/source-package/openssl) · [Distroless upstream](https://github.com/GoogleContainerTools/distroless/blob/main/README.md)
