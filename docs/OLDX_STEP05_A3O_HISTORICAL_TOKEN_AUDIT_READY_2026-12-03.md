# Step 05 A3O historical token audit read prepared

A3N owner actual was `GENERIC_AUTHORIZATION_HINT` and `INSUFFICIENT_EVIDENCE`. A3J failed private hosted health and passed guarded cleanup. A3O uses a different evidence source. It does not read the A3K report or the A3J journal. Starting checkpoint `79df56a`.

## One request after separate owner approval

The runner fixes the project to `oldx-staging`, the window to `2026-12-03T14:15:00Z` inclusive through `2026-12-03T14:55:00Z` exclusive, and the exact A3J target account and project-derived Workflows service agent. It uses only the documented IAM Credentials Data Access filter for `GenerateIdToken`. It sends one TLS request to Logging `entries:list`, page size 10, with a partial response for status code, authorization checks and pagination presence. Redirects, transport failures and non-200 responses stop. A pagination token makes the result incomplete and is never followed. [Logging entries.list](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list) · [Logging partial responses](https://docs.cloud.google.com/logging/docs/api) · [IAM Credentials audit coverage](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)

The runner requires root and the exact approval argument. It prompts privately for an already-issued owner OAuth access token with existing permission to see these staging Data Access entries. There is no SDK invocation, OAuth refresh or credential discovery. If echo-free input is unavailable, it stops. The token stays out of command arguments, output and files. After accepting the token, the runner exclusively creates a new mode-0600 A3O marker before the query. A failed or incomplete read still consumes this marker. All earlier markers are outside its scope.

Only fixed diagnostic categories, bounded counts and the pagination presence bit are emitted. Code 7 reports a recorded permission denial. Explicit code 0 reports success unless contradicted by the relevant authorization checks. An omitted status code stays unknown because the partial response may omit evidence. The result does not correlate any matching audit row to A3J's execution ID. No visible match leaves the historical event unresolved given unknown coverage, retention, permission and resource representation. A successful token record also leaves Gateway audience acceptance, Invoker and ingress unresolved.

Ten focused synthetic tests and Python compilation passed. The real audit read and live response projection are unverified. A3O is **prepared, pending separate owner read approval, and unexecuted**. No IAM, logging, Workflow, Product or Production changes were made. Step 05 stays ACTIVE, hosted/security HOLD, Product and Production OFF.

After separate approval, run the following from the updated repository root in owner root WSL with an existing authorized owner token available. Enter the token only at the hidden local prompt. Share only the emitted A3O category lines.

```bash
printf '%s\n' 'a9a17394336920d281efb2f8a5505edb31191595bd00c21a6dcdda18c0da7a2a  scripts/step05-a3o-historical-token-audit-once.py' | sha256sum -c - && python3 -I -B scripts/step05-a3o-historical-token-audit-once.py --a3o-owner-approved-one-historical-audit-read
```
