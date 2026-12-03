# Step 05 A3M local forensic source receipt

A3M is ready for the owner to run locally. The starting GitHub checkpoint was `70812dc40f709c25adf95c32211a943552933b1d` on `security-hardening-review`. The A3J, A3K and A3L Desktop script SHA256 values matched their recorded receipts. Only the source files and sanitized checkpoint documentation were reviewed.

## What the source establishes

- A3J verified the temporary Workflow source, which specified OIDC and the Gateway root URL as the audience. It verified the temporary Invoker policy by readback and then submitted the single execution. Its terminal journal recorded the execution state and health result without saving the execution error object. The readback and ordering leave effective authorization at execution time unresolved.
- A3K serialized `textPayload`, `jsonPayload`, `protoPayload` and `severity` across both entries, then applied a broad regex. A match can come from INFO or ERROR, from an object key or string, or from an incidental number. The owner receipt records the aggregate `AUTHORIZATION_DENIED`. The earlier A3K handoff's attribution to the ERROR message exceeds the classifier's evidence.
- A3L scanned strings reached through its allowlisted keys, with depth, width and length caps. It skipped numeric values and subtrees behind keys such as `metadata`. The punctuation accepted by its denial regex also differed from A3K's. These are verified mechanisms for the discrepancy. The actual triggering field, severity, HTTP response, denied permission and cause remain unknown until the owner runs the local projection. Zero matching Gateway entries in A3K establishes only the result of that filter and time window.

## Local projection

A3M opens the existing report read-only and rejects symlinks, nonregular files, other owners, modes other than 0600, and files above 16 MiB. It validates the A3K v1 schema, project, zero write counters and captured Workflow execution labels. It replays the A3K authorization pattern across the batch and per entry, compares it with the A3L selection and denial pattern, and checks nested values for allowlisted signals. The summary contains fixed labels, bounded counts and allowlisted codes or permission mentions. A matching error code or HTTP field in an ERROR entry is a denial signal. It does not establish which system denied access or which permission was evaluated.

Nine new synthetic tests and Python compilation passed. The private report was never opened by Codex, and A3M has not been run against it. No Cloud requests, Workflow activity, IAM changes, marker changes or previous tests were performed. Product and Production remain OFF. Hosted acceptance and security gates remain HOLD.

From the repository root in owner root WSL, after reviewing the A3M source in the updated checkout, run this one command.

```bash
printf '%s\n' '15f9155883dd9bea59e109331e026ef43b703548e0c7c947b6498ee2da53560e  scripts/step05-a3m-local-auth-denial-forensics.py' | sha256sum -c - && python3 -I -B scripts/step05-a3m-local-auth-denial-forensics.py --a3m-local-forensics-only
```

Share only the emitted A3M summary. If evidence stays insufficient, the next candidate is one separately approved read of already-existing `GenerateIdToken` audit entries scoped to the exact A3J caller and execution window. This tests a single token-generation hypothesis. Missing records leave it unresolved because visibility, Data Access coverage and whether the operation generated an observable entry are unproven. [Service Account Credentials audit logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
