# Step 05 A2G source-only runtime verification

The owner reported the exact retained A2F runtime-probe container was removed and its absence confirmed. Both A2F markers are consumed and the original failed START evidence is preserved. The owner-host artifacts are private. Issue #17 records the result reported by the owner's command. [Owner cleanup confirmation](https://github.com/yasminparmar087-ops/oldx-website/issues/17#issuecomment-7311980526)

A2G defaults OFF and has a separate one-shot marker at `/root/.oldx-step05-stage-a2g-once-20261201`. It reuses the repaired create and inspect policy for Docker's local driver with `max-size=1m`, `max-file=1` and `compress=false`. The cached-base path checks each exact digest reference, selected local image ID and linux/amd64 platform. Creates use pull-never and builds use pull=false. BuildKit may resolve pinned metadata and locked npm can fetch public packages. The workflow uses the existing local host and has no provisioned or billable cloud steps.

Marker-free admission checks the clean exact approved Git revision, tool hashes, historical proofs, local daemon and API, 24 GiB storage admission, prior A2E cleanup, both cached bases, and the original A2F cleanup. It checks the A2F execution marker, STOP summary, CREATE ID and original START error, then the owner-pinned cleanup artifacts and current exact-ID absence. Historical evidence hashes are rechecked before marker claim, before each build and at completion.

After admission A2G runs the runtime and builder Node 24 probes, the two locked dependency preparations, all four source imports, and the Mediator build and OFF runtime. Gateway, Backend and Reader follow in order only after each preceding role's complete PASS, including exact cleanup. Any failure stops further work. The shared session retains bounded private command and failure records, verifies ownership and stopped state for non-force cleanup, and requires full removal acknowledgment and exact absence.

## Private preflight input

The published owner confirmation omits the actual cleanup marker pathname and raw receipt format. A2G requires the owner to identify the original retained files in a root-owned mode-0600 JSON index at `/root/.oldx-step05-a2f-cleanup-evidence-index.json`. This index points to the existing marker and existing command receipts and pins their exact bytes. Leave the originals intact. Each artifact must be a regular root-owned private file beneath a canonical root-owned private directory under `/root`. Keep the index and all artifact details private.

```json
{
  "schema": "oldx.a2g.a2f-cleanup-index.v1",
  "attempt": "<24-hex attempt from original A2F marker>",
  "containerId": "<64-hex original CREATE ID>",
  "cleanupMarker": {"path": "<absolute original cleanup marker path>", "sha256": "<64-hex digest>"},
  "removal": {"path": "<absolute existing removal receipt path>", "sha256": "<64-hex digest>"},
  "absence": {"path": "<absolute existing absence receipt path>", "sha256": "<64-hex digest>"}
}
```

The saved removal and absence receipts must expose `code`, `timedOut`, `overflow`, `stdout` and `stderr` as in the shared bounded-command record. Removal must show exit 0, complete output, the exact full ID on stdout and empty stderr. Absence must show exit 1, complete output and the exact full-ID absence response. Compatibility with the private receipts is pending owner-side verification. If they were retained in another format or lack required fields, admission stops. Preserve the evidence for a source adapter review. The index alone and the public screenshot cannot release A2G.

## Verification and approval

Node 24.22.3 ran only the new A2G offline suite. All 14 cases passed. The separate no-argument CLI invocation returned the default-OFF STOP with exit 1. Historical suites and live operations were omitted. Actual WSL storage, daemon, cached bases, private cleanup artifacts and runtime remain unverified in this session.

Runner SHA-256 is `9d66610cff15597973eeae73dbae6052cd57034926f12fc1412ec48b711bec7b`. The exact approved-source command is posted on [Issue #17](https://github.com/yasminparmar087-ops/oldx-website/issues/17) after the review ref is verified. The command requires a separate explicit owner approval for this exact source and local execution scope.

Step 05 ACTIVE. G2/G4/G8, security and hosted HOLD. Production OFF/NO-GO.
