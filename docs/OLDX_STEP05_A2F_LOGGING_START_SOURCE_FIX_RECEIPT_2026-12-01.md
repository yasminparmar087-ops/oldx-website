# Step 05 A2F logging START source repair

The owner verified the original private START receipt and reported Docker's exact causal clause: “failed to initialize logging driver: compression cannot be enabled when max file count is 1.” The first runtime-base container was created, START exited 1, and LOGS exited 1. The owner last observed the exact container in created state with ExitCode 128 and OOMKilled false. Cleanup remains unconfirmed, the A2F marker is consumed, and the Node process and later work did not run. This closes the cause investigation for the original START failure. [Owner evidence in Issue #17](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7291343865)

## Source and caller audit

- Shared create retains the local driver, max-size=1m, and max-file=1, and explicitly adds compress=false. Inspect requires exactly those three options, including string false for compression and the existing equivalent one-MiB representations.
- A2C, A2D, A2E, and A2F share the session through runApprovedWorkflow. Both base Node version probes, all four source-import probes, and all four candidate runtime containers use its create and inspect policy. The historical A2E exact-target cleanup checks its original two-option inspect shape through a dedicated verifier. Its frozen target and past receipts remain intact.
- The session records the raw START response privately, then persists the primary failure before diagnostics or mutation. If START failed, unavailable logs are recorded separately and cleanup can continue only after re-verifying the acknowledged create ID, image, name, labels, session/isolation policy, and eligible stopped state. A failed START never triggers stop. Non-force removal requires the full ID acknowledgment and a specific absence response for that ID. START stays FAILED even with verified removal. Node and source success still require validated logs and structured results. Candidate success still requires validated log capture, the structured OFF probe and verified shutdown and cleanup.
- START command evidence and the primary runtime receipt must be durable before cleanup can proceed. The new tests use temporary private evidence and a synthetic Docker transport. Six existing suite fixtures were aligned with the new inspect fields and logging config. Those suites were not run.

## Source verification

Node 24.22.3, `node scripts/step05-start-logging-repair.test.mjs`: 36 passed, 0 failed, 0 skipped, exit 0, 12676.898521 ms on final source. Node syntax checks passed for all ten changed scripts and Git diff check passed. No live Docker, npm installation, builds, scans, registry, Cloud, or production operations were performed. The retained A2F container, consumed A2F marker, and prior owner evidence were untouched.

| Production source | SHA-256 |
| --- | --- |
| `scripts/step05-stage-a2c-session.mjs` | `021f2451935bc779424eaa5bff94948f9016c23e2c52a3b16c754791200d6dfb` |
| `scripts/step05-four-role-candidate-support.mjs` | `61dc6ea6f9b0d9a834dae9c3bc77f028a7ba66b644343b43894e3b8f4b278712` |
| `scripts/step05-stage-a2f-control.mjs` | `8608d430c4a5e233a540080485d69a3629235453f612aa92a9b7a18fd78bb81a` |

## Two separate owner decisions

1. **Retained A2F container cleanup only.** Prepare a one-shot cleanup packet pinned to the exact private CREATE/START/inspect evidence and A2F marker. On explicit owner approval, use the native local daemon to freshly inspect the exact full ID and verify the original name, image, scope, attempt, role, source, original logging policy, and isolation. Require created or exited, stopped, unpaused, non-restarting, non-dead and OOM false. Preserve the old receipts and marker. Allow at most one non-force removal of that ID, with a durable exact removal acknowledgment and fresh exact-ID absence proof. Identity or state drift, ambiguous output, or missing evidence stops the operation. Keep this packet independent of candidate execution.
2. **Fresh local candidate execution only after verified retained-container cleanup.** Prepare a separately approved, default-OFF entry point with a new namespace and marker, pinned source and launcher hashes, and guards for the consumed A2F record and the verified cleanup. The existing A2F entry point remains blocked by its consumed marker. Fresh preflight must confirm local daemon, storage, tool/proof identity, and both exact cached base identities. Run both isolated Node probes, two locked dependency materializations and all four source-import probes. Require Mediator candidate image startup, UID65532/isolation, OFF health 200 and Product 503, graceful shutdown, and exact cleanup before Gateway, Backend and Reader in order. Stop on first failure. Scope stays local with existing cached bases, disk/time guards and locked npm reads. Scans, publishing, hosted work, and risk decisions remain separate gates.

The two packets are plans. Neither has owner approval or a released new command in this checkpoint. Real Node probes, candidate images and OFF runtime remain unverified. Step 05 is ACTIVE. G2/G4/G8, security and hosted remain HOLD. Production stays OFF/NO-GO.
