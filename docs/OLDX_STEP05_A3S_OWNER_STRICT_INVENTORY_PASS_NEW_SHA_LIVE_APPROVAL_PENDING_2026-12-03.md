# Bajuto Step05 — A3S owner actual strict inventory PASS; new source SHA requires new live approval (2026-12-03)

## Observed owner evidence (~21:46 IST)

Owner root WSL ran the strictly local A3S command on the original hash-pinned preflight source, explicitly passing the real A3I receipt path. Screenshot confirms:

```text
step05-post-a3o-private-off-health-once.py: OK
A3S_FULL_INVENTORY_CORRECT_PATH=PASS
A3S_CLOUD_CALLS=0
A3S_SDK_CALLS=0
A3S_WRITES=0
```

This proves the **complete** `read_inventory()` validation, not merely subset/syntactic checks, succeeds when passed the owner-root receipt `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json`. Previous A3R `FileNotFoundError` at line 141 was due to obsolete filename with spurious `-once`. A3Q SSL/TLS context PASS, A3P marker and journal ABSENT, no Cloud work from this attempt. **Do not claim final hosted/OIDC Gateway health PASS, IAM or workflow changes**. SDK authentication and Cloud control-plane runtime checks remain unverified for the fixed full runner.

## GitHub verified source and approval boundary

- Target: `yasminparmar087-ops/oldx-website`, `security-hardening-review`.
- Earlier one-invocation owner authorization was for original runner at commit `0f844deca0a9be801ccd53dedd67f4268c2d96e2`, SHA256 `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`; this invocation ended in **LOCAL_PREFLIGHT_OR_MARKER_UNAVAILABLE** and does not authorize replay/new source.
- Corrected runner source commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6`; exact SHA256 `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`.
- Source diff strictly one filename replacement; existing gateway immutable/OFF, Workflow OIDC one execution, conditional Invoker lint/expiry/propagation (if needed), private journal, bounded cleanup guards remain as before. Old focused tests and evidence preserved. **No new live invocation of this SHA yet**.
- Use exact pinned commit for any later download/execution. Preserve prior A3G–A3O one-shot markers/receipt, the old runner source and all journals; do not overwrite or rerun them.

## Next proposed single live action — explicit new owner approval required

After the owner's independent consent for corrected SHA `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`, one NEW one-shot attempt on `oldx-staging/asia-south1` against the EXISTING private OFF Gateway:
- one temporary Workflow creation, **one** OIDC GET /healthz execution, bounded polling and root-only evidence preservation before identity-guarded cleanup;
- if needed only one temporary Gateway-local conditional `roles/run.invoker` binding using approved Mediator caller, path/host/time expiry within 20 minutes, conditional lint, >=8-minute propagation wait, ETag compare-and-swap removal;
- user agrees to exclusive Workflow and target Gateway direct IAM policy operator window during execution; possible small staging charges and possibility of separate reconciliation if any write/cleanup uncertain.
- Absolutely no public ingress, Product ON, production, other IAM edges, secret changes, API enablement, redeploy, or repetition of previous test markers.

Owner local Desktop already contains old filename `step05-post-a3o-private-off-health-once.py`. **Never overwrite it**. For next approved attempt use distinct filename `step05-post-a3o-private-off-health-fixed-20261203.py`, download pinned commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6`, exact SHA256 verification before any execution. If new marker/journal is unexpectedly present, stop and reconcile; **do not clear marker**.

**Current status:** `A3S_LOCAL_FULL_INVENTORY_PASS`; `POST_A3O_NEW_SHA_LIVE_NOT_YET_AUTHORIZED`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`; other security exit gates HOLD.
