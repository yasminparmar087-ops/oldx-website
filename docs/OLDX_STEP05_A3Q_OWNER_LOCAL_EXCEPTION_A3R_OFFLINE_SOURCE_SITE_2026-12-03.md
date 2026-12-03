# Bajuto Step05 A3Q actual local inventory error, SSL PASS — pinpoint root cause offline

**2026-12-03 ~21:39 IST.** Owner WSL screenshot shows exact SHA-pinned runner source `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`, and:
```text
step05-post-a3o-private-off-health-once.py: OK
A3Q_FULL_INVENTORY=LOCAL_PARSING_OR_IO_ERROR
A3Q_TLS_CONTEXT=PASS
A3Q_CLOUD_CALLS=0
A3Q_AUTH_TOKEN_REQUESTS=0
A3Q_WRITES=0
```
Compared to A3P, A3I receipt at earlier timestamp was root-owned regular 0600 JSON VALID and limited scope MATCH; new post-A3O marker and journal were ABSENT, Cloud calls 0. A3Q full `read_inventory` raised **one of** `OSError, ValueError, TypeError, RecursionError` rather than its own `Stop`; caller's broad local catch did not expose exception class or source line. Source at owner-approved commit `0f844deca0a9be801ccd53dedd67f4268c2d96e2` indicates possible strict duplicate-key JSON parser error (`unique_object()` raises ValueError), local file read failure or unexpected type/recursion; exact source location not yet established. `Transport('synthetic-offline-placeholder')` TLS context initialization PASS. **Do not guess root cause, fix or rewrite receipt.**

## A3R next local diagnostic: exact exception class and safe source-site only (NO Cloud)

Owner already has hash-pinned source on Windows Desktop and existing root-only A3I receipt. A3R imports it via `runpy.run_path(..., run_name='a3r_offline_inspection')` and invokes **only** `read_inventory()`, no `main`, SDK or Cloud. It catches errors and emits only fixed class labels and the *approved source's integer line number and allowlisted function*, not exception text, traceback dumps, receipts, UID, URI, tokens, policies, identifiers or content. No files written or markers reset.

```bash
(
 set -euo pipefail
 cd '/mnt/c/Users/Yasmin Parmar/Desktop'
 printf '%s\n' 'a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5  step05-post-a3o-private-off-health-once.py' | sha256sum -c -
 python3 -I -B - <<'PY'
import runpy
src = runpy.run_path("step05-post-a3o-private-off-health-once.py", run_name="a3r_offline_inspection")
allow_fns = {"read_inventory", "decode", "unique_object", "invalid_constant", "gateway_identity", "scoped_revision", "require"}
allow_errors = (OSError, ValueError, TypeError, RecursionError)
try:
    src["read_inventory"](src["A3I_RECEIPT"])
    print("A3R_FULL_INVENTORY=PASS")
except src["Stop"] as exc:
    safe = {"INVENTORY_FILE_INVALID", "INVENTORY_FILE_CHANGED", "INVENTORY_SCOPE_INVALID", "GATEWAY_IDENTITY_INVALID"}
    name = str(exc)
    print("A3R_VALIDATION_STOP=" + (name if name in safe else "OTHER_STOP"))
except allow_errors as exc:
    print("A3R_EXCEPTION_CLASS=" + type(exc).__name__)
    site = "UNKNOWN"
    t = exc.__traceback__
    while t:
        f = t.tb_frame.f_code
        if f.co_filename.endswith("step05-post-a3o-private-off-health-once.py") and f.co_name in allow_fns:
            site = f.co_name + "_LINE_" + str(t.tb_lineno)
        t = t.tb_next
    print("A3R_SOURCE_SITE=" + site)
print("A3R_CLOUD_CALLS=0")
print("A3R_SDK_CALLS=0")
print("A3R_FILE_WRITES=0")
PY
)
```

After a class+line report, make one specific source-only fix with Codex and new focused synthetic tests. If strict JSON duplicate keys are observed, **do not remove strict parser guard**; review root-only receipt contents locally with a sanitizing diagnostic and create a new independently verified artifact only if truly warranted, without fabricating previous Cloud evidence. Do not modify/overwrite old receipt or consumed markers. Any future live Cloud test needs a *new distinct exact owner authorization*; previous single invocation consumed even though no Cloud mutations observed.

Current status `A3Q_FULL_INVENTORY_LOCAL_EXCEPTION`; `A3R_PENDING`; `STEP05_ACTIVE`; `PRODUCT_OFF`, `PRODUCTION_OFF`; hosted health unproven, old G2/G4/G8/security gates HOLD.
