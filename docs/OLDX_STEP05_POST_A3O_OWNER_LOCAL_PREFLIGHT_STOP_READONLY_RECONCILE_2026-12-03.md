# Bajuto Step 05 — post-A3O owner live attempt local preflight STOP; no replay (2026-12-03)

## Owner screenshot ~21:33 IST

Owner root WSL Desktop obtained and hash-verified the exact approved runner from source commit `0f844deca0a9be801ccd53dedd67f4268c2d96e2`, SHA256 `a0f9e447347aa00916ae37d484909a373ac015b05826e30650aa4a4d294df0e5`:

```text
step05-post-a3o-private-off-health-once.py: OK
POST_A3O_STOP=LOCAL_PREFLIGHT_OR_MARKER_UNAVAILABLE
```

There was **no** `POST_A3O_ONE_SHOT_MARKER=CONSUMED` line and no `POST_A3O_` Cloud-stage summary. The script source prints this generic STOP on `OSError`, `ValueError`, `RecursionError`, `KeyboardInterrupt` within the local preflight `read_inventory(A3I_RECEIPT)`, `Transport(access_token())`, `claim_marker(MARKER)`, `Journal(JOURNAL)`. An independent `Stop` exception would print its specific label. **Do not assume precisely which local step failed, or that neither marker nor journal was created.** `claim_marker` can precede failure in `Journal`; don't reset or rerun. This output provides no hosted Gateway health response and does not establish any Cloud mutation; core forward work is only called after marker/journal creation and `POST_A3O_ONE_SHOT_MARKER=CONSUMED` output.

## Immediate next action — local filesystem metadata/receipt sanity, ZERO cloud operations

Run one bounded root WSL Python `-B` inspection that only lstat checks the following exact local paths (do not output contents, tokens, IAM policy, Gateway URI, or private journal):
- `/root/.oldx-step05-a3i-correct-terminal-condition-readonly-20261203.json` (existing private A3I receipt)
- `/root/.oldx-step05-post-a3o-private-off-health-once-20261203` (new marker)
- `/root/.oldx-step05-post-a3o-private-off-health-once-20261203.jsonl` (new journal)

If and ONLY if the A3I receipt is a root-owned regular file with permissions 0600 and size 1..262144, validate JSON structure without emitting its contents; report `A3P_A3I_JSON=VALID|INVALID`, `A3P_A3I_CONTRACT=MATCH|MISMATCH` for the explicitly checked public scope fields. This does not read A3J/A3K logs and does not touch gcloud/Cloud, change files or consume markers.

Based on this outcome, use LOCAL Codex to diagnose the exact **first exception** with synthetic fixtures/source only, and only propose a **new separately authorized and SHA-pinned** one-shot live action if safe. Current approval was for exactly one invocation and it has already been invoked, with unknown local marker state. Do not treat the absence of a `CONSUMED` print as proof marker absent. If marker/journal exists, preserve and reconcile. If all three local checks show no marker/journal and A3I receipt invalid, repair receipt source logic using approved evidence without rerunning prior Cloud checks; require new explicit action boundary.

**State:** `POST_A3O_OWNER_LOCAL_PREFLIGHT_STOP`; `HOSTED_HEALTH_NOT_PROVED`; `STEP05_ACTIVE`; `PRODUCT_OFF`; `PRODUCTION_OFF`. No replays of A3G–A3O markers or A3J hosted test; prior risk holds G2/G4/G8, IAM and provenance unchanged.
