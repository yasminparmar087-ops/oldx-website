# Bajuto Step 05 — A3R owner actual local path mismatch, one-line source fix (2026-12-03)

## Evidence

Owner root WSL screenshot at approximately 21:42 IST following the strictly local A3R probe against exact approved runner SHA256 `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`:

```text
step05-post-a3o-private-off-health-once.py: OK
A3R_EXCEPTION_CLASS=FileNotFoundError
A3R_SOURCE_SITE=read_inventory_LINE_141
A3R_CLOUD_CALLS=0
A3R_SDK_CALLS=0
A3R_FILE_WRITES=0
```

**Confirmed local preflight cause:** the owner's A3P screenshot had independently shown the *actual* existing A3I receipt `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json` is a root-owned mode 0600 regular file, valid JSON, correct limited scope. The previously approved Python runner constant `A3I_RECEIPT`, by mistake, was `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-once-20261203.json` (**extraneous `-once`**). Its `os.open()` raised `FileNotFoundError` at line 141. A3Q TLS context PASS and A3P post-A3O new marker/journal ABSENT; no Cloud health attempt happened. There may still be untested subsequent guards, so this is **not** full preflight PASS or hosted proof.

## Exact source-only fix and verified byte-equivalent diff

Updated `scripts/step05-post-a3o-private-off-health-once.py` on `security-hardening-review` at commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6`.

- OLD SHA256: `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`
- NEW SHA256: `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`
- Static source comparison confirmed that replacing exactly the incorrect path string in the original approved source produces exactly the full new GitHub source; **no other runner code change**.
- SHA256 calculation was crosschecked against the original known owner-verified SHA and standard SHA256 `abc` test vector.
- **Source-only GitHub change, NO owner/live invocation of NEW SHA**, NO new tests claimed. The old owner's one-invocation live approval was already used; its marker/journal were absent at A3P, but cannot authorize a different SHA without explicit new consent.
- Preserve A3I receipt, A3G–A3O markers, earlier journals and security evidence; do not alter original receipt or use A3O again.

## Smallest next local step, zero Google Cloud

The existing old Desktop source may be re-used **strictly as an imported function**, passing the proven actual path directly into `read_inventory(correct_path)`. It is the exact same full strict validation that the new runner now uses, so it avoids a code download solely for offline probe. Perform checksum against the old Desktop source before import, do not call `main()`.

```bash
(
 set -euo pipefail
 cd '/mnt/c/Users/Yasmin Parmar/Desktop'
 printf '%s\n' 'a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5  step05-post-a3o-private-off-health-once.py' | sha256sum -c -
 python3 -I -B - <<'PY'
import runpy
src = runpy.run_path('step05-post-a3o-private-off-health-once.py', run_name='a3s_local_receipt_only')
p = '/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json'
try:
    src['read_inventory'](p)
    print('A3S_FULL_INVENTORY_CORRECT_PATH=PASS')
except src['Stop'] as e:
    allowed = {'INVENTORY_FILE_INVALID','INVENTORY_FILE_CHANGED','INVENTORY_SCOPE_INVALID','GATEWAY_IDENTITY_INVALID'}
    value = str(e)
    print('A3S_FULL_INVENTORY_CORRECT_PATH=' + (value if value in allowed else 'OTHER_VALIDATION_STOP'))
except (OSError,ValueError,TypeError,RecursionError) as e:
    print('A3S_LOCAL_EXCEPTION_CLASS=' + type(e).__name__)
print('A3S_CLOUD_CALLS=0')
print('A3S_SDK_CALLS=0')
print('A3S_WRITES=0')
PY
)
```

If `A3S_FULL_INVENTORY_CORRECT_PATH=PASS`, only the inventory gate is proven (not SDK authentication, Cloud preflight, IAM, hosted health, cleanup or Step05 exit). If another error appears, investigate that exact mismatch locally, never fabricate/overwrite receipt. For actual new runner live execution after local PASS, separately request SHA-specific owner approval with a fresh one-shot boundary, exact project/operator exclusivity, risk/cost and cleanup requirements. Do not replay old live command.

**Status:** `A3R_OWNER_FILENOTFOUND_ROOT_CAUSE_CONFIRMED`; `A3S_LOCAL_FULL_INVENTORY_PENDING`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`.
