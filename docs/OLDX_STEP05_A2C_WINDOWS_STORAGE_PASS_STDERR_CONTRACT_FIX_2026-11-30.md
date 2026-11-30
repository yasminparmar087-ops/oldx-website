# BAJUTO Step05 A2C — Actual Windows D: PASS with stderrPresent, strict stderr guard causing false STOP (source review)

Date: 2026-11-30 ~00:26 IST. User screenshot from WSL Root running a NEW independent read-only native Node/PowerShell storage check WITHOUT any repository path dependence. This checkpoint is diagnostic evidence, NOT consent to rerun A2C.

## Owner-visible actual diagnostic

```json
{"check":"A2C_STORAGE_READ_ONLY","phase":"COMPLETE","exitCode":0,"timedOut":false,"overflow":false,"stderrPresent":true,"passed":true,"freeGiB":59,"totalGiB":92,"marker":"ABSENT"}
```

The user verified a Windows HKCU WSL distro entry for `OLDX-Ubuntu-24.04`, D: backing drive, `DriveInfo('D:\\').IsReady` and available capacity. The read-only test returned successful structured JSON with process exit0; D: has ~59 GiB free vs A2C 24GiB minimum. **No real A2C Docker/base/npm/build happened in this diagnostic**. At screenshot time the new A2C one-shot marker remained ABSENT.

**Important causal boundary:** read-only diagnostic used a slightly different PowerShell inline script (status/phase fields, IsReady and rounded GiB) from the frozen A2C script (distro/drive/freeBytes/totalBytes), but used the same child executable and restricted `PATH`, `WSL_INTEROP`, `WSL_DISTRO_NAME` environment, same `-EncodedCommand`, 12s and 8192-byte cap. Thus observed `stderrPresent:true` strongly points to the frozen runner's over-strict `!result.stderr.trim()` predicate, but is not final proof that the old original subprocess also had exit0 and stderr (its stdout/stderr were not retained on early STOP).

Independently fetched exact approved source `1b8e56bcc289057ef059cfbe02a4de4560786ec4`, `scripts/step05-stage-a2c-once.mjs` lines 39–45:
```js
const result=await boundedCommand('/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(WINDOWS_STORAGE_SCRIPT,'utf16le').toString('base64')],
  {timeout:12000,limit:8192,env:{PATH:process.env.PATH,WSL_INTEROP:process.env.WSL_INTEROP??'',WSL_DISTRO_NAME:'OLDX-Ubuntu-24.04'}});
must(!commandFailure(result,'WINDOWS_STORAGE')&&!result.stderr.trim(),'A2C_WINDOWS_STORAGE_UNVERIFIED');
return JSON.parse(result.stdout);
```
It rejects **every** nonempty stderr, including successful native Windows child process exit0 with a validated structured result. This is an unintended over-strict admission condition, not a measured D: capacity failure. That check executes **before** marker claim at line49, so the prior `A2C_WINDOWS_STORAGE_UNVERIFIED` owner STOP was pre-marker. Do NOT rerun old A2C/Stage A or erase markers.

## One consolidated source-only engineering correction — no more repeated diagnostics

Codex or engineer should make **one versioned, fail-closed storage subprocess validation**. Recommend:
1. Update `WINDOWS_STORAGE_SCRIPT` (and runner consumer together) to emit exactly one bounded fixed-schema response with explicit `schema/version`, `status`, `distro`, `drive`, exact numeric **freeBytes/totalBytes**, and evidence that registry distro match count=1, drive matches D, DriveInfo ready and numeric capacity are checked; error response fixed code only, no BasePath/account details.
2. In the JS parent, require process code exactly0, `timedOut=false`, `overflow=false`, exact one strict JSON stdout object, correct schema/status/keys/types/known distro+drive, safe integer and free<=total; then use existing `validateStorage` and native Linux/Docker same-device/physical threshold. Separately store or report only boolean/hash/bounded safe class of stderr (no text); **do not use mere nonempty stderr as an automatic failure** when the validated stdout and exit code conclusively establish completion. **Never** accept partial/malformed/multiple/fabricated stdout, unknown error/timeout/overflow/nonzero exit or stdout success with failing validation. If stderr indicates fatal conditions, reconcile by requiring an explicit structured STOP/exit1 from the tightly scoped PowerShell script; don't blindly hide all errors with `2>/dev/null`.
3. Include new NEGATIVE source-only tests using synthetic Windows child transport for: exit0 + harmless nonempty stderr + exact PASS, exit0 + false PASS JSON, malformed/trailing stdout, wrong distro/drive, invalid freeBytes/totalBytes, below24GiB, duplicate registry/missing drive/error response, exit1, timeout, overflow, stdout+stderr conflict, immutable exact source freeze and marker unclaimed on preflight failure. Tests should use **original** actual Windows storage code path with mocked transport. No old 36/35/38 suites replay.
4. Source review of other A2C admission predicates for the same anti-pattern: operationally non-authoritative stderr treated as failure despite independently authenticated complete structured JSON; do this in one review, not endless one-by-one fixes. Preserve strict old 4-proof IDs/Node>=24.12/base cache/D: physical>=24GiB/nonroot/network-none/OFF/first-role STOP/durable cleanup.
5. New source-only correction commit on `security-hardening-review`, update AGENTS/Handoff/receipt/Issue17, verify all source hashes. A2C code changed => old owner approval was tied to `1b8e56bcc...`; require NEW explicit owner consent + pinned hash-verified WSL command after correction. **Do not execute live A2C now.** Reuse original fresh clone or new pinned clone with careful source identity; no old marker deletion, no repeated prior H2A* scans/builds/registry/Cloud. One controlled attempt only after approval.

**Separate worry:** local Linux/Docker virtual filesystem capacity and immutable bases remain not yet verified; Windows physical capacity PASS does not prove actual candidate build. Exact old Stage A cause still UNKNOWN. A2C source 36 offline tests were simulated transport and do not establish actual candidate acceptance. Security HOLD, Step05 ACTIVE, production OFF/NO-GO.

Source baseline branch HEAD (before this docs checkpoint): `bd6823660a995fc86c3458fddf817fe8ae5ea7b5`.

## 30 Nov 2026 — implementation checkpoint

Consolidated source correction implemented;72 NEW offline cases PASS/exit0, PowerShell parse-only PASS and Node7 syntax PASS. Full file-by-file corrections, proof limits, remaining blockers and newly pinned owner approval packet are appended to [existing A2C receipt](OLDX_STEP05_STAGE_A2C_CANARY_SOURCE_RECEIPT_2026-11-29.md). No live storage probe/build/scan/Cloud or old test repeated. Same A2C markers and historical evidence preserved; new operational consent required. Step05 ACTIVE/security HOLD/production OFF. Final commit and fully substituted command in Issue17.
