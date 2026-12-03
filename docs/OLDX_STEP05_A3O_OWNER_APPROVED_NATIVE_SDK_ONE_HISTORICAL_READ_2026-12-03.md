# Bajuto Step 05 A3O — owner approved one historical audit read; native SDK token wrapper

**Date:** 2026-12-03 ~20:49 IST | **Repo:** `yasminparmar087-ops/oldx-website` | **Branch:** `security-hardening-review`.

## Owner consent and actual state

After A3N `A3N_ERROR_WORDING_CLASS=GENERIC_AUTHORIZATION_HINT` and `A3N_ROOT_CAUSE=INSUFFICIENT_EVIDENCE`, the owner explicitly replied **"ha manjuri chhe"** to **one** staging-only read of already-existing `GenerateIdToken` Data Access audit logs for the historic A3J Workflow attempt. There is no authorization to enable new logging, modify IAM, create a workflow, retry A3J, access Production or enable Product. The actual A3O Cloud request is **NOT RUN YET**. Earlier root markers stay consumed.

The A3O audit query is pinned from previously reviewed/source-tested `scripts/step05-a3o-historical-token-audit-once.py` (SHA256 `a9a17394336920d281efb2f8a5505edb31191595bd00c21a6dcdda18c0da7a2a`, 10 earlier synthetic tests PASS). Only one request to `logging.googleapis.com/v2/entries:list` for `projects/oldx-staging`, exact `GenerateIdToken`, expected Workflows service agent + Mediator caller, `2026-12-03T14:15:00Z` through `14:55:00Z`, max 10 results, no pagination, no retry. Fixed partial response fields only: status(code), authorizationInfo(permission,granted), pagination token presence. HTTP POST is a **read-only Entries.List API method**, not a mutation.

## Native SDK authentication upgrade (same A3O marker)

The previous A3O script used `getpass` to ask for a manually acquired access token. After approval, a smaller verified wrapper now obtains the owner's existing OAuth access token **internally** using the already verified Linux-native SDK path and `CLOUDSDK_CONFIG`; account and project flags are explicit; subprocess stdout is captured in memory and stderr suppressed. No token is printed, supplied as a command argument, saved to disk, committed or uploaded. It loads and byte-hash verifies the original source before calling its precise existing `claim_marker`, `list_once`, and `summarize` functions.

**Wrapper path:** `scripts/step05-a3o-native-sdk-audit-once.py` SHA256 `a1928de61d4c60be74a76bdf4296105947149ce4eab2f57de91bd3bae4f9b8a7`. New local Python compilation and **7 separate wrapper-only synthetic tests PASS** (root/scope, hash fail-closed, hidden SDK token, rejection, marker no-repeat, one request, failure stop); no real Cloud SDK or Logging query was invoked in those tests. Existing original runner tests were not repeated.

**Important:** both original A3O and native-SDK wrapper use **the exact same** `/root/.oldx-step05-a3o-historical-token-audit-read-once-20261203` root-only mode 0600 marker. Once consumed, **neither** form may be re-run; do not remove or reset marker. Token authentication occurs before consuming the marker. Any post-marker error/timeout is a terminal no-retry outcome; do not infer missing audit events.

### One owner WSL Desktop command

Run **once** in the earlier working root WSL. This downloads only two pinned source files from the current commit (no repo checkout, no past tests), verifies both SHA256, then executes the wrapper. The native Google SDK account `yasminparmar087@gmail.com` must already have access; no login/credential prompting or secret paste is needed. If a file/hash/SDK preflight fails, the script doesn't perform a Logging read.

```bash
(
 set -euo pipefail
 cd "/mnt/c/Users/Yasmin Parmar/Desktop"
 base="https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/65a222e30b2473d0b2e0c5664ec32ed1e2f2a920/scripts"
 curl -fsSL --retry 0 "$base/step05-a3o-historical-token-audit-once.py" -o step05-a3o-historical-token-audit-once.py
 curl -fsSL --retry 0 "$base/step05-a3o-native-sdk-audit-once.py" -o step05-a3o-native-sdk-audit-once.py
 printf '%s\n' \
 'a9a17394336920d281efb2f8a5505edb31191595bd00c21a6dcdda18c0da7a2a  step05-a3o-historical-token-audit-once.py' \
 'a1928de61d4c60be74a76bdf4296105947149ce4eab2f57de91bd3bae4f9b8a7  step05-a3o-native-sdk-audit-once.py' | sha256sum -c -
 python3 -I -B step05-a3o-native-sdk-audit-once.py --a3o-owner-approved-one-historical-audit-read
)
```

**Success/limited diagnostic output**: `A3O_ONE_SHOT_MARKER=CONSUMED`, `A3O_MATCHES=N`, `A3O_DENIED=N`, `A3O_SUCCEEDED=N`, `A3O_UNKNOWN=N`, `A3O_PAGINATION_PRESENT=YES|NO`, and `A3O_RESULT=DENIED|SUCCEEDED|NO_VISIBLE_MATCH|AMBIGUOUS_OR_INCOMPLETE`. On `A3O_RESULT=READ_UNAVAILABLE_NO_RETRY` or any `A3O_STOP` label, do not rerun. Share only these fixed labels as screenshot; never share owner token, IAM logs or credentials.

**Evidence limits:** a matching historical event might still be unrelated to A3J because this filter lacks execution-ID correlation; no match may be due to Data Access audit coverage, retention, identity, permission visibility or request representation. Even a successful token issuance does not prove Gateway authorization or private routing. No new permissions, logging enable, IAM writes, Workflows execution or Production action are approved.

**Status at documentation:** `A3O_OWNER_APPROVED_NOT_YET_CLOUD_EXECUTED`, `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`. All G2/G4/G8, inherited/effective IAM, image provenance, HIGH CVE and nine secret-custody gates remain HOLD.
