# BAJUTO Step05 — H2AU first approved A+B+C owner run: preflight PASS; final outcome pending safe read-only inspection

2026-11-29 ~17:29 IST. Owner WSL root screenshot after the H2AU one-shot A+B+C command (approved and saved in `docs/OLDX_STEP05_H2AU_OWNER_ONE_ABC_EXECUTION_APPROVED_2026-11-29.md`). Branch `security-hardening-review`. H2AU source immutable `52a61e8e372fc11d800260c23e649413c07aa48a`, code checkpoint `3b55e4a831c0d0d6e66ee0bf67d2ad19d809cc80`.

Screenshot-grounded terminal output:

```text
H2AU_PREFLIGHT=PASS_BEFORE_AUTH
H2AU_SUMMARY_SHA256=909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1
H2AU_PRODUCTION=OFF_NO_GO
```

Return to WSL root prompt is visible. No 15-source bootstrap hash failure was printed. The critical preflight stage indeed PASSED before authentication, removing the previously observed H2AT PRELIGHT/8KiB historical-file limit barrier. **Do not claim Owner SDK refresh, fresh-token validation, registry GETs, four manifests, local OFF runtime, Grype scans, cleanup, CVE acceptance or Step05 completion from these lines alone.** H2AU code prints the SHA and production marker in `finally` regardless of normal return or STOP.

Grounded next read-only endpoint: exact fixed private summary `/root/oldx-h2au-recovery-20261129/summary.json`, scope `oldx.h2au.four-proofs.corrected-runtime.v1`, expected SHA256 `909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1`.

**Next only:** ONE owner WSL root read-only inspector using stock Python -I -B. Check evidence dir owner/type/mode; `lstat` private regular summary with owner0/mode<=0700/size<=131072, compute SHA, compare exact expected before JSON parse. Print only fixed-code `scope`, `phase`, `outcome`, `failureCode`, `failureStage`, `failureType`, `handoff.status`, `roles[mediator|gateway|backend|reader].status/httpStatus/failureCode`. Check existence only of `auth-result.json`, four proof files and H2AU-exclusive preflight/auth/reader/proof/runtime markers. Do not access/token-print any credentials, private manifests, logs or arbitrary exception messages, and no SDK/registry/Docker/Grype/Cloud calls or writes. Do not repeat H2AU even if markers absent; the human-approved attempt is consumed and its artifacts must remain unchanged.

Next step depends strictly on bounded actual summary. Existing 15-step launch status remains Step05 ACTIVE, G2/G4/G8/security/hosted HOLD, production OFF/NO-GO. Screenshot itself is not independent live verification of all four image proofs or runtime.
