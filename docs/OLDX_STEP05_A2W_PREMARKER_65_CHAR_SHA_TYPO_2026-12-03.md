# Bajuto Step05 A2W — first owner run PREMARKER 65-character SHA typo, single-character correction

**3 December 2026 IST** | **Branch:** `security-hardening-review` | **Production:** OFF | **No Cloud Run create occurred in this failed attempt**

## Owner screenshot, exact result
The owner executed the previous pinned A2W wrapper; `A2W_THREE_PINNED_HASHES_AND_SYNTAX=PASS`, then the eight new A2W offline tests displayed `..E..E..` and `Ran 8 tests in 0.044s` / `FAILED (errors=2)`. The only two errors were:
- `test_03_import_frozen_a2v_body_no_change` — `a2w.Stop: FROZEN_A2V_BODY_HASH_MISMATCH`
- `test_06_one_post_and_receipt_metadata_only` — the **same** `FROZEN_A2V_BODY_HASH_MISMATCH`, before any mocked POST.

Wrapper then printed `STOP: A2W NEW TESTS FAILED`, and returned to root WSL prompt. **It never invoked the A2W create script after tests**, so the A2W one-shot marker was **not created in this attempt**, no A2W create POST was sent, no operation receipt was created in this attempt and no new Cloud Run service resulted from this command. Prior A2V/A2U/A2R markers remain CONSUMED — do not reset or repeat them. This observation does **not** independently rule out external service creation.

## Precise defect verified against frozen code and deterministic payload
The original A2W script embedded `BODY_SHA` as `cf6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98` (**65 hex characters**). It accidentally **prefixed a `c`** to the actual 64-hex SHA256 of the immutable A2V service JSON. The A2V source `scripts/step05-a2v-mediator-validateonly-once.py` (Git blob `36d5443599eacd2d75f60074c88b431168f2107d`) formats its strict body as `json.dumps(payload,separators=(',', ':'),sort_keys=True).encode('utf-8')`. Independently recomputing the exact source-derived 963-byte JSON gives:
```text
FROZEN_A2V_BODY_SHA256=f6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98
```
The user’s A2V terminal screenshot also displayed this 64-character SHA; previous generated documents had carried forward the erroneous extra `c`, which must **not** be trusted. This was a pinned hash transcription bug in A2W, **not** a changed A2V image/service account/network/body. No cloud deployment error.

## Exact minimal committed corrections (and no rework)
1. In [A2W create-only runner](../scripts/step05-a2w-first-mediator-create-only-once.py), replaced the original 65-character `BODY_SHA` with the correct 64-character value by deleting just the leading `c`, preserving the rest of the source **byte-for-byte**. Commit `aee646c93217be4e7854aa0579d91c16399442fe`, new Git blob `7fadfc5e24f8d2374d5b75704fe6bb376d38fa25`.
2. In [A2W focused tests](../scripts/step05-a2w-first-mediator-create-only-once.test.py) added a single assertion in existing test03: `self.assertRegex(m.BODY_SHA, r'^[0-9a-f]{64}$')`. Correct final test file was reconstructed from the original eight-test Git blob and independently read back. Commit `0b6dca4d9e9fc56bfccc5f2824c7dfdbf7fc8019`, new Git blob `9e155b8dfa0fc1b77a041b4ecc0045366246f2e4`. Exactly **8 test methods**, all accept `self`; no duplicated test code remains.
3. **Unchanged:** frozen A2V body source blob `36d5443599eacd2d75f60074c88b431168f2107d`; one exact POST `.../services?serviceId=oldx-c2-mediator-h2ah` only, current A2J immutable child image, existing SA, internal ingress, existing VPC/subnet, `OLDX_H2AH_ENABLED=false`, min0/max1, no secrets, no IAM grants/production. A2W creates its own root-only one-shot marker *before* authorization/POST and stores the returned operation ID in a root-only JSON file.

**Only TWO previously failing offline tests remain to reexecute:** `A2WNewFocused.test_03_import_frozen_a2v_body_no_change`, `A2WNewFocused.test_06_one_post_and_receipt_metadata_only`. The other six A2W tests already showed PASS in the owner screenshot and need not be rerun. Both new tests must PASS before any real create request. Source hash and syntax verification is necessary; it is not a repeat of the old suite.

### Safety boundary for recovery
Owner previous explicit approval for **ONE** private staging OFF Mediator create-only with potential cost and bounded OFF-only security risk remains scoped. A new hash-pinned wrapper must check A2W marker/receipt absence, fetch exact corrected A2W + focused test + frozen A2V Git blobs, verify hashes/syntax, run **only the two previously failed offline tests**, recheck marker/receipt, then invoke unchanged A2W first-create-only routine once. If the marker was consumed by any other process, STOP without redoing POST. On success, record the Cloud Run Operation name; an accepted Operation is not READY, so no automatic second POST/health claim.

**Status:** `A2W_6_OFFLINE_TESTS_OWNER_PASS`, `A2W_2_PRIOR_FAILS_CORRECTED_SOURCE_READY_NOT_REEXECUTED`, `A2W_FIRST_CREATE_POST_NOT_SENT_BY_FAILED_WRAPPER`, `A2W_MARKER_NOT_CREATED_BY_FAILED_WRAPPER`, `STEP05_ACTIVE`, `G2/G4/G8_SECURITY_PROVENANCE_HOSTED_HOLD`, `PRODUCT_OFF_PRODUCTION_OFF`.
