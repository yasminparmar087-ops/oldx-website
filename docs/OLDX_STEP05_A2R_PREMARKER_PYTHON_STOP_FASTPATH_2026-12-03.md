# Bajuto Step05 — A2R owner WSL PREMARKER Python preflight STOP and proven-A2P fast recovery

**3 December 2026 (IST)** | Branch `security-hardening-review` | **NO cloud execution from source correction; Production OFF**.

## Actual user screenshot: exact narrow result
Owner root `OLDX-Ubuntu-24.04` terminal screenshot after old pinned A2R launcher:
```
A2R_GITHUB_HASHES_AND_SYNTAX=PASS
Ran 11 tests in 0.058s
OK
A2R_FOCUSED_TESTS=PASS
STOP_A2R_NO_AUTO_RETRY_PINNED_OWNER_PYTHON_MISSING
A2R_PROVENANCE_AND_HOSTED=HOLD PRODUCTION=OFF
STOP: A2R INCOMPLETE; DO NOT RETRY
```
The screenshot is a **PREMARKER STOP**, not an IAM API failure: the old immutable source `b7e135e4d891fc883c06221e7fe96a89491c44e7` calls `preflight()`, then `consume_once()`, then obtains owner token and performs up to five IAM `testIamPermissions` REST calls. The specific exception `PINNED_OWNER_PYTHON_MISSING` was thrown inside `preflight()` **after** the check that the new A2R marker does not exist and before marker creation. Thus, given the screenshot and source order, original A2R one-shot was **NOT CONSUMED**, no A2R token and **ZERO** A2R IAM HTTP requests were issued. The code's umbrella "DO NOT RETRY" label was over-broad for an explicitly proven premarker failure; preserve all old markers and do not rerun old frozen operations. This does **not** prove exactly whether the bundled file is absent versus non-executable, symlinked or wrong ownership: the old composite guard distinguished none of these.

## Cause: unjustified optional Python assumption in A2R, not an SDK reinstall problem
A2R original source forced `/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/platform/bundledpythonunix/bin/python3` and refused to proceed unless it was a regular non-symlink root-owned executable. This interpreter is not guaranteed in a Linux SDK archive. The user's prior **actual A2P SUCCESS** used the same pinned `.../bin/gcloud`, the same isolated owner config, and its built-in Python selection without demanding a bundled-Python path. The screenshot showed owner `python3` works for downloading/passing 11 tests. Official Google `gcloud topic startup` says on Linux versioned archives without bundled Python, gcloud searches for suitable system `python3`/`python`; no reinstall needed.

Reference: https://docs.cloud.google.com/sdk/gcloud/reference/topic/startup

## Minimal recovery code already pushed (not a cloud run)
* [A2R amended same path](../scripts/step05-a2r-deployer-four-sa-readonly.py) **new verified Git blob `b2f5e625742a3555d12020da0b146ba8c587270c`** (9,232 bytes), historical initial blob `b7e135e4d891fc883c06221e7fe96a89491c44e7` preserved by Git.
  * Removed hard requirement on `SDK_ROOT/platform/bundledpythonunix/bin/python3`.
  * `sdk_env()` explicitly removes inherited stale `CLOUDSDK_PYTHON` so the existing SDK selects supported system Python.
  * Simplified from 3 SDK calls (active account, project and token) to exactly **one** explicit `--project=oldx-staging --account=yasminparmar087@gmail.com auth print-access-token`, matching successful A2P's known good principal+project pin. No auth login or config write.
  * Reused native/default existing proxy handling (A2P pattern), maintained no redirects and 30s request bounds.
  * Retained original five exact allowlisted Resource Manager/IAM `testIamPermissions` calls, all scoped project/service accounts and read-only despite POST, output limited to returned/not-returned permissions, with IAM hold.
  * Retained `preflight()` WSL root + exact earlier A2N/A2O/A2P marker safety, same **new** A2R one-shot marker atomic fsync before token or IAM calls. Any failure *after* this marker is CONSUMED, no reruns or deletes.
* [FOUR newly scoped recovery offline tests](../scripts/step05-a2r-premarker-sdk-recovery.test.py) **new Git blob `f85b080659626adc7789a0ccf545e78819252088`** (2,676 bytes). These test `CLOUDSDK_PYTHON` removal, preflight behavior with missing bundled Python, exactly one pinned-owner token call, fail-closed bad token. New tests **PREPARED / GITHUB HASH READBACK MATCH**; **not yet run on owner WSL**. Previous **11/11 old A2R tests PASS** in owner's screenshot, do not rerun them unchanged.

## Scope of next runner
Because old A2R stopped before the marker/auth/API, the next hash-pinned *corrected source* invocation is the **first actual A2R permission-check attempt**, not replay of an already consumed remote attempt. It may use the owner’s existing scoped consent for five read-only permission tests implicit in executing the previous instructed command; if owner wants further approval, require it before execution. First verify exact new commit/file Git blob identities and Python syntax, run **only 4 newly focused recovery offline tests**, inspect that A2R marker is still missing, and then run the default-OFF A2R script with the same exact approval flag **once**. On STOP after marker, do not automatically retry or reset the marker.

**No other work replay:** A2J four builds/publication, A2K/A2L Syft/Grype scans, A2N/A2O/A2P metadata calls, H2Z/service-agent role, dedicated VPC/PGA, Cloud Run old H2W, all others remain frozen. Actual IAM permission results UNKNOWN, not PASS or denied, until screenshot of successful first A2R probe. G2/G4/G8/security/provenance/hosted HOLD; Production OFF.

### Future further step after real A2R
Exact secret IDs/numeric versions, distinct independent controller trust custody, six per-target Invoker edges and private run.app DNS/egress, independent provenance of genuinely new controlled build, remaining 12 CVE applicability/risk and private hosted OFF acceptance are still open and must not be labeled DONE.
