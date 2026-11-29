# BAJUTO Step05 — OWNER H2AR ACTUAL first denied socket.__new__; next H2AS safe source-only path

Date: 2026-11-29 ~15:03 IST. Branch `security-hardening-review`.
Evidence: owner-provided screenshot after ONE separately approved H2AR diagnostic, source at immutable commit `013a5b4f650a189562bdf9f63d27751c74f0e54c`, final prior source receipt `docs/OLDX_STEP05_H2AR_NAME_ONLY_DIAGNOSTIC_SOURCE_RECEIPT_2026-11-29.md`.

## Verified directly from owner's terminal screenshot

```text
H2AR_RESULT=DENIED
H2AR_FIRST_DENIED_EVENT=socket.__new__
H2AR_RECEIPT_SHA256=b9aeff3479198572e896c30190a318aa550afcb45700610c08233954bddc7886
H2AR_PRODUCTION=OFF_NO_GO
```

Result is a **successful one-shot safe event classification**, NOT a successful cached token retrieval, Cloud SDK acceptance, manifest acquisition, hosted gate, CVE acceptance or Step05 completion. Previous H2AQ actual: `OWNER_TOKEN_SDK_NETWORK_OR_MUTATION_FORBIDDEN`, H2AQ had stopped **before its new marker and any four OCI GETs**, all roles NOT_ATTEMPTED and proof files absent. Old Mediator scan imported57 findings/18HIGH/0Critical; do not rerun.

## Precise inference boundaries

CPython audit event `socket.__new__` occurs when creating a socket object (official Python 3.12+/current audit-events table: https://docs.python.org/3/library/audit_events.html ; socket library reference). It **does NOT establish** that `socket.connect`, a DNS query, an HTTP request or a remote network operation succeeded. It also does not identify which module/function initiated the attempt; H2AR explicitly never recorded its call site/arguments. Actual cached Owner USER token presence/expiry still UNKNOWN; do not claim invalidity or availability. Audit hard-deny remained in place; do not permit socket creation, connect or background refresh as an unreviewed shortcut.

Current unresolved blocker: native installed SDK 594.0.1 path during `from googlecloudsdk.core.credentials import store` and/or `store.Load(account=OWNER,prevent_refresh=True,allow_account_impersonation=False)` requests socket construction under unchanged hard-deny. Need avoid this dependency **without weakening the explicit no-network/no-write proof**. No H2AR reruns or marker reset.

## Proposed NEXT H2AS — ONE source-only Codex task, no live execution approved

Work ONLY in `yasminparmar087-ops/oldx-website` branch `security-hardening-review`. Read `AGENTS.md`, latest Handoff, this owner result, H2AR actual receipt/source, H2AQ/H2AP frozen source/receipts, current Issue #17. Preserve user dirty Handoff/`.firebaserc`. Use minimal code/tests and GitHub checkpoint; no repeats.

1. **Prefer static inspection first**: inspect source of installed native Google SDK credentials `store.Load` / `creds` imports only if their exact version is available or can be read *passively* from owner-side WSL via a future clearly printed read-only source inspection. Public mirrors may be background only, NOT proof of installed SDK exact implementation. Identify whether socket creation happens at import-time or credential-load time; if unable, report UNKNOWN, no guessing. Avoid any credential data or broad filesystem scanning.
2. Evaluate a minimal **fail-closed, versioned alternate cached Owner USER access-token reader** using only already-existing `credentials.db` and `access_tokens.db` in immutable SQLite read-only mode. The reader must bind the exact local Owner/project/account and any actual token cache metadata, validate expiry and USER identity securely; neither read nor print raw token in diagnostics. **Do not assume cache schema or stored token existence**; if exact schema/identity cannot be verified offline, STOP and propose separate narrowly scoped consent for legitimate token refresh rather than a fake success. Never read/write SDK credential files during source-only tests.
3. Avoid broad exception permitting `socket.__new__` (or monkeypatching audit to ignore it), silently running standard `gcloud auth print-access-token`, refreshing, logging in, persisting access tokens, Docker auth, insecure TLS or bypassing ownership. The old H2AQ/H2AP/H2AO/H2AM/H2AN/H2AJ/H2AR one-shot attempts/evidence and markers are immutable.
4. Implement only if an independently auditable path exists: new additive H2AS default-OFF source, strict new marker/evidence namespace, token read in anonymous in-memory IPC only, expiry bounds, raw token never in argv/env/log/file/GitHub/screenshot, no network/write capability, and EXACT old manifests/OCI/run-stage controls preserved. If not safe/provable, deliver a source-only decision memo with blocker and ONE separately approved fallback.
5. Run only NEW focused offline mocks for exact schema/identity/expiry, wrong user, expired/missing, WAL incompatibility, no socket/no subprocess/no mutation, failed prior marker no-repeat, privacy, unique versioned source, and failure/rollback; do NOT rerun old 18/13/21/26/19 tests/builds/scans/CI or live SDK.
6. Push only source/test/receipt/AGENTS/latest Handoff + Issue #17 on review branch, verified final SHA, exact one future narrowly approved **diagnostic or acquisition scope** with command only after separately approved. No live SDK, user auth/registry/OCI, Docker/Grype, Cloud Run/IAM/KMS/Firebase/Billing, production or CVE changes.

**No new H2AS live execution approval is granted**. Next step is source-only work; if the correct cached USER token cannot be validated without socket or its cache is empty/expired, STOP and request NEW permission for one tightly controlled supported auth refresh instead of circumventing hard deny. Step05 ACTIVE, G2/G4/G8/security/hosted HOLD; production OFF/NO-GO.


## H2AS source result — 29 Nov 2026

Implemented in c687664d646ba03334534ed8ed8a509fe5dd14c4. See [canonical H2AS receipt](OLDX_STEP05_H2AS_SDK_FREE_USER_CACHE_SOURCE_RECEIPT_2026-11-29.md) for exact installed-source contracts, 17 distinct NEW passing offline cases, intermediate failures, remaining actual-cache unknowns and ONE future separately approved assessment command. No live execution approval assumed; all HOLD/NO-GO preserved.
