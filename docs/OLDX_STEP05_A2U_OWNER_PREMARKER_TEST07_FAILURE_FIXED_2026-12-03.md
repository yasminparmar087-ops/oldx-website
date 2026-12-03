# Bajuto Step05 A2U — owner PREMARKER unittest error, one-line test-only fix

**Date:** 3 Dec 2026 IST | Branch `security-hardening-review` | **No A2U remote reads/writes occurred in this attempt; Production OFF**

## Exact owner screenshot
Owner root WSL ran previous hash-pinned A2U launcher from commit `6048ab857e1ba9d3646dea270e7bbc0cfdbd73c5`. Screenshot shows:
```
A2U_SOURCE_HASHES_AND_SYNTAX=PASS
......E
ERROR: test_07_marker_before_auth_and_no_repeat
TypeError: Tests.test_07_marker_before_auth_and_no_repeat() takes 0 positional arguments but 1 was given
Ran 7 tests in 0.002s
FAILED (errors=1)
STOP: A2U FOCUSED TESTS FAILED
```
The wrapper exited immediately on `test.returncode != 0` **before** launching `step05-a2u-four-off-prewrite-readonly-once.py`; therefore `A2U_PREWRITE_ONE_SHOT_MARKER=CONSUMED` was not printed, the A2U script did not run, the A2U one-shot marker **was not created by this attempt**, and **zero A2U Cloud Run service GETs** were issued. Do not confuse this with an earlier consumed A2R marker, which stays untouched. The generic `NO RETRY` guard applies after new A2U marker consumption, not to this test-only premarker failure. Confirm marker is absent before proceeding.

## Exact cause and minimal change
The initial A2U test source Git blob `f8c150da9e2793fb715ed0da15bdf3c32b0a0ea9` defined test 07 inside a `unittest.TestCase` subclass as `def test_07_marker_before_auth_and_no_repeat():` without the required `self` argument. Unittest injects one instance argument, causing the sole TypeError. The first six tests were shown by dots as successful; neither the new A2T 11 tests nor remote GETs ran.

One-line test-only change was committed on `security-hardening-review`:
- commit `b5074ec9a38e73d21036865fa8c2b72a3726223f`
- [fixed test](../scripts/step05-a2u-four-off-prewrite-readonly-once.test.py) Git blob `37afa41ca7d1a538892ead2eef97e8ded26d94a5`: `def test_07_marker_before_auth_and_no_repeat(self):`
- A2U original runner [same immutable source](../scripts/step05-a2u-four-off-prewrite-readonly-once.py) blob `066966614afd3dbd7c1a1d8fa0ffc1fc1d576dd6` **unchanged**; its six pinned A2T source hashes and existing Cloud Run 4-name allowlist unchanged.
- Verified GitHub readback all **seven** unittest method definitions now accept `self`. Independent connector-side A2T source assembly checks against immutable 4-role manifest, A2J proposal, bootstrap and server **PASS**. These are static checks; **fixed 7 Python tests have not yet been executed** (do not mislabel 7/7 PASS).

## Narrow guarded recovery
Owner may run a **new hash-pinned wrapper** for the unchanged A2U runner plus fixed A2U test, same exact previous read-only A2U scope. It must first verify A2U marker is absent, frozen Git blob hashes, Python syntax; run exactly seven *new* A2U offline tests (the first six should be fast), then execute unchanged A2U one-shot runner **once**. The runner itself verifies six pinned A2T files and runs 11 unexecuted A2T offline tests BEFORE creating its new one-shot A2U marker, then at most four read-only Cloud Run exact-name GETs (once marker consumed). No repeat after any postmarker failure; no marker deletion/reset. HTTP 200 → service already exists STOP; 404 means `NOT_FOUND_OR_NOT_VISIBLE`, not independently proven absence. No Cloud Run create/update, no Secret Manager, IAM grant, Docker or Product enablement allowed.

**Status:** `A2U_TEST07_SOURCE_FIXED_AND_READBACK_VERIFIED`, `A2U_7_FOCUSED_TESTS_PENDING_OWNER_RERUN`, `A2T_11_NEW_TESTS_PENDING`, `A2U_CLOUD_GETS=NOT_RUN`, `A2U_MARKER=NOT_CREATED_BY_FAILED_WRAPPER`, `A2R=CONSUMED_DO_NOT_REPEAT`, `Step05=ACTIVE`, `Production=OFF`.

## Earlier canonical boundaries
- [A2U one-shot prewrite and cloud/read-only scope](OLDX_STEP05_A2U_FIRST_PRIVATE_OFF_PREWRITE_SCOPE_2026-12-03.md)
- [A2T private OFF source-only proposal](OLDX_STEP05_A2T_PRIVATE_OFF_NO_SECRET_FASTPATH_SOURCE_2026-12-03.md)
