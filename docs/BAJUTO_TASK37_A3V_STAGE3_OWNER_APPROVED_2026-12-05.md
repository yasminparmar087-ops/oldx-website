# Task 37 — A3V Stage 3 owner-approved exact private hosted health (2026-12-05 IST)

Owner replied "ha manjuri chhe" to the explicit request for one controlled Stage 3 authenticated /health request, necessary temporary scoped Invoker permission and guarded cleanup. Stage 1 COMPLETE_WITH_LIMITS and Stage 2 PASS_PRIVATE_OFF_READY remain preserved. Stage 3 authorized, not yet executed.

Use the existing reviewed runner and baseline from immutable commit fe7c5c40ed1d7559f07fc77aca30ff27b1653d27:
- scripts/step05-a3v-private-off-health-once.py SHA256 65089d4e113be5fd6cff6cc2d31297bca29d45bfffe3a3e407fb0dbc018dc34a.
- scripts/step05-post-a3o-private-off-health-once.py SHA256 ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b.
- Owner-local Stage 2 release receipt SHA256 1585d59c375ad8cf208ffa1503f662fa9b2784502caa9f8d99602ca310806c45 (actual owner screenshot). Both source hashes independently recomputed on GitHub readback in this chat.
- CLI flags --owner-approved-a3v-one-private-off-health --exclusive-workflow-and-gateway-policy-window --release-receipt-sha256=1585d59c375ad8cf208ffa1503f662fa9b2784502caa9f8d99602ca310806c45.

Owner must keep Gateway policy and Workflow free of concurrent operator modifications during run. Exact staging target oldx-c2-gateway-h2ah, revision oldx-c2-gateway-h2ah-a3v-20261205; image sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3. One temporary Workflow with existing mediator caller identity, one private OIDC GET /health, conditional exact Gateway-only Invoker grant if needed, existing bounded propagation wait and cleanup. No other IAM, public access, API enable, builds, scans, deployments, customer data, Product or Production. Small temporary Cloud usage charges possible. Root-private one-shot marker /root/.oldx-step05-a3v-private-off-health-once-20261203 and corresponding .jsonl journal; never replay or reset. If interruption or unknown, read-only reconciliation; preserve receipts. No automatic GitHub result reporting in this existing runner; screenshot required.

Original runner has six focused Python tests recorded in OLDX_STEP05_A3V_HEALTH_ROUTE_SOURCE_RECEIPT_2026-12-03.md; no code changes and no tests repeated. Live owner host not accessible from chat; no Cloud operation was performed. Hosted PASS and cleanup still pending. Step05 ACTIVE, wider security gates HOLD.
