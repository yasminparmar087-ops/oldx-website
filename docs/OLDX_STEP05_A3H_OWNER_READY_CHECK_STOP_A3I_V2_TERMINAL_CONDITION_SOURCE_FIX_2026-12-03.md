# Bajuto Step05 A3H owner STOP — A3I Cloud Run v2 terminalCondition correction, separate read-only continuation

**Date:** 2026-12-03 ~19:49 IST. **Project:** `oldx-staging` **Region:** `asia-south1` **Branch:** `security-hardening-review`. Production/Product OFF.

## Actual owner evidence, no replays

Owner root WSL ran previous SHA-pinned `step05-a3h-gateway-workflows-remainder-readonly-once.py` and shared screenshot. Exact output:

```text
step05-a3h-gateway-workflows-remainder-readonly-once.py: OK
A3H_READONLY_ONE_SHOT_MARKER=CONSUMED
A3H_STOP=GATEWAY_READY_CONDITION_UNKNOWN
A3H_NO_RETRY_PRESERVE_ROOT_MARKER_NO_PRODUCT_OR_PRODUCTION_CHANGE
```

A3H's first exact **Gateway Cloud Run v2 GET returned parsed JSON**, passing service name, UID, private ingress, no IAM bypass, reconcile and generation/revision checks; it stopped at a separate, source-code-specific READY check. **This is not evidence Cloud Run is unhealthy or of an operational deployment failure.** A3H did not query exact Workflows name or Gateway IAM, did not save successful A3H receipt, and did no writes. **A3H marker is consumed. Never rerun A3H, reset its marker, or re-enable the A3G APIs.**

## Confirmed source defect

The exact A3H Python SHA-256 `fa2bca5f5f3b4615ca465c67ff184132194e65d0049f020ee9e970b5a386b3fe` tests only:
```python
conditions = d.get("conditions") or []
need(any(c.get("type") == "Ready" and c.get("state") == "CONDITION_SUCCEEDED" for c in conditions),
     "GATEWAY_READY_CONDITION_UNKNOWN")
```
This is an incorrect readiness selector for Cloud Run **v2 Service**. Official Cloud Run v2 Service reference says `terminalCondition` carries the *service's* readiness status and `conditions[]` carries conditions of *other associated subresources*. The correct strict check is:
```python
terminal = d.get("terminalCondition")
need(isinstance(terminal, dict), "GATEWAY_TERMINAL_CONDITION_ABSENT")
need(terminal.get("type") == "Ready" and terminal.get("state") == "CONDITION_SUCCEEDED",
     "GATEWAY_TERMINAL_CONDITION_NOT_READY")
```
Official Google references:
- https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services
- https://docs.cloud.google.com/run/docs/reference/rest/v2/Condition

**Potential false-negative diagnosis is source-proven; actual current terminalCondition state remains unobserved**, so A3I MUST re-read once and stop if unknown/failed rather than claim successful readiness.

## New distinct A3I source-only packet; NO owner/cloud run yet

A3I source prepared as a downloadable file for owner's Windows Desktop:
- `step05-a3i-terminal-condition-remainder-readonly-once.py`
- SHA256 `1bea45ec0fef44b96b3ee90e86e1bd45b90fc0ab837101a866057d989664ed1f`
- accompanying `test_step05_a3i_terminal_condition_new.py` SHA256 `01fa9cc444132596af1bc72b3a5dd3842f6f68bdcd617fc42ce0c02bf9d16e04`
- Source compared with the actually pinned A3H script; the only material logic change is readiness from `conditions` to Cloud Run v2 `terminalCondition`; plus distinct A3I labels, root receipt, root marker and A3H marker/success-receipt prerequisite.
- Python syntax compilation **PASS** and **21/21 NEW isolated offline unit tests PASS**, including succeed with empty associated `conditions[]`, strict failed/pending/missing terminalCondition cases, private ingress/immutable image/VPC/OFF safety checks, IAM public member/conditional role cases. Did NOT repeat old tests or builds/scans.
- **A3I Cloud GETs NOT RUN**. Script isn't yet committed to GitHub; user has downloadable source file in this conversation.

Source claims at most **3 separate new read-only exact GETs**, in one SHA-checked **one-shot** owner-run sequence:
1. Gateway `projects/oldx-staging/locations/asia-south1/services/oldx-c2-gateway-h2ah` via Cloud Run v2 GET: re-read strictly necessary `terminalCondition`, fresh immutable private OFF configuration, obtain current default `run.app` URI and service UID. This narrow re-read is necessary because prior A3H stopped without retaining a successful Gateway receipt; no prior A3B/A3C/A3D verification rerun.
2. Previously unread Workflows v1 exact name `oldx-step05-a3e-one-gateway-off-health-20261203`: require HTTP404 NOT_FOUND_OR_NOT_VISIBLE; 200/403 stop.
3. Previously unread target Cloud Run Gateway direct `:getIamPolicy?options.requestedPolicyVersion=3`: no public bindings; store etag and full policy **only** in new root-only local 0600 receipt. Do not print/store raw IAM policy or bearer tokens in GitHub.

A3I requires A3G consumed root marker, A3H consumed root marker, **A3H successful receipt absent**, native SDK and root WSL; consumes a **new** `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-once-20261203` marker **before** token/new reads; never repeat on STOP, timeout or partial. Private local successful receipt `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json`. No change to IAM, Cloud Run services, Workflows, VPC, secrets, Product or production.

### User command (only after new source file downloaded to Desktop)

```bash
printf '%s\n' '1bea45ec0fef44b96b3ee90e86e1bd45b90fc0ab837101a866057d989664ed1f  step05-a3i-terminal-condition-remainder-readonly-once.py' | sha256sum -c - && python3 -B step05-a3i-terminal-condition-remainder-readonly-once.py --a3i-terminal-condition-remainder-readonly-once
```

Success is **only** `A3I_RESULT=READONLY_REMAINDER_PASS_PRIVATE_OFF_HEALTH_NOT_YET_RUN`. On `A3I_STOP`, do not rerun; read resulting STOP code and make a new bounded reconciliation. A3I creates **no** workflow / Invoker grant / execution / actual hosted HTTP.

## Next after actual PASS

Implement separate receipt-guarded Workflows-OIDC one-time internal Gateway `GET /healthz` and exactly target-specific Mediator SA Invoker IAM only if absent, one execution, identity-safe cleanup under existing scoped owner approval. No other six Invoker edges or broad project IAM, no public ingress, no Product ON/Production deployment, no old H2AD9 Scheduler repeat. Keep A2J/A2L/A2N/O/P/A2R/U/V/A2W/X/Y/Z/A3B/C/D/E/F/G/H no-repeat markers and remaining security, provenance, HIGH CVE, secret custody, effective inherited IAM, G2/G4/G8 Step05 exit and Production HOLD.

**Current state:** `A3G_SUCCESS`; `A3H_READY_CHECK_SOURCE_FALSE_NEGATIVE_POSSIBLE_STOP`; `A3I_SOURCE_ONLY_READY_TO_OWNER_RUN`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`.
