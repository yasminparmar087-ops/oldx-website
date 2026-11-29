# BAJUTO Step 05 A2C — Actual Windows storage verification STOP, NO build, classified one-shot read-only next

Date 2026-11-30 ~00:13 IST, owner Windows CMD + WSL screenshot. Owner ran approved A2C from direct `OLDX-Ubuntu-24.04` root using old approved SHA `1b8e56bcc289057ef059cfbe02a4de4560786ec4` and the existing `/root/oldx-stage-a2c-source-RFKVC3j` clone. Git clean/code-diff/ancestry and runner SHA256 were shown OK. Actual output:
```json
{"scope":"oldx.stage-a2c.mediator-first.v1","status":"STOP","code":"A2C_WINDOWS_STORAGE_UNVERIFIED","execution":"NOT_ASSERTED_CHECK_PRESERVED_A2C_MARKER","production":"OFF","security":"HOLD"}
```

## Exact source-causal boundary verified
The frozen source `scripts/step05-stage-a2c-once.mjs`:
- Lines24–38 validate scope, source and local Node/npm/Docker executable.
- Lines39–42 launch fixed `powershell.exe` via bounded child with `-NoProfile -NonInteractive -EncodedCommand`, 12s/8192-byte caps and restricted env `PATH, WSL_INTEROP, WSL_DISTRO_NAME`. It rejects nonzero exit, timeout/overflow and *any* stderr with `A2C_WINDOWS_STORAGE_UNVERIFIED`.
- Its inline PowerShell script from `scripts/step05-stage-a2c-preflight.mjs` checks the Windows HKCU WSL distro registry entry exists exactly once, verifies underlying `BasePath` drive is `D:\`, then reads `DriveInfo('D:\').AvailableFreeSpace`. Failures are collapsed to a safe generic error/exit1.
- Line45 calls the storage check. Line49 is the first A2C marker claim. Therefore this particular stop **predates** the global A2C marker and Docker image/runtime/built candidate, regardless of earlier source-only test results.
- Exact cause is NOT YET PROVEN: possible interop subprocess spawn/timeout/stderr, missing/ambiguous registry entry, drive mismatch or DriveInfo error. Do not assume D: storage insufficient or Docker failure. WSL Linux virtual 929GiB free does NOT prove Windows physical space.
- The earlier local WSL scope error was separately corrected by invoking WSL root without sudo, verified PASS on all 5 predicates/marker absent.

Microsoft WSL official support notes Windows-native executables launch from Linux using WSL interop/environment: https://learn.microsoft.com/en-us/windows/dev-environment/wsl-interop and WSL_INTEROP server semantics: https://github.com/microsoft/WSL/blob/master/doc/docs/technical-documentation/interop.md. Distinguish from source of actual error.

## SINGLE proposed targeted read-only classifier (run in existing root WSL; NO A2C rerun)

The new diagnostic must execute only a separately prepared *stage-classified* PowerShell registry/drive/space read via `powershell.exe` under the SAME restricted child environment, version/caps as the approved runner, and print only: `exitCode`, `timedOut`, `overflow`, `stderrPresent`, `phase` one of REGISTRY/DRIVE/SPACE/COMPLETE/UNPARSEABLE, and safe total/free GiB only after PASS, plus marker status. No arbitrary PowerShell stderr/messages, usernames, BasePath, Git secrets, Windows paths, IDs, or credentials. No marker writes, no Docker/npm, no old Stage A/H2A builds/scan, no Cloud/registry calls. If result is not actionable, make ONE consolidated source-only correction for the environment probe with new affected synthetic tests; do not loop run other old operations.

In Windows CMD `wsl -d OLDX-Ubuntu-24.04 -u root`, then WSL root paste:

```bash
cd /root/oldx-stage-a2c-source-RFKVC3j || exit 1
/root/oldx-tools/node-v24.22.3-linux-x64/bin/node --input-type=module <<'BAJUTO_STORAGE_CHECK'
import {boundedCommand} from './scripts/step05-four-role-candidate-support.mjs';
import {existsSync} from 'node:fs';
const ps = String.raw`$ErrorActionPreference='Stop';$phase='REGISTRY';try{$items=@(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' | ForEach-Object {Get-ItemProperty $_.PSPath} | Where-Object {$_.DistributionName -ceq 'OLDX-Ubuntu-24.04'});if($items.Count -ne 1){throw 'DISTRO'};$phase='DRIVE';$base=[string]$items[0].BasePath;$base=$base.Replace('\\?\','');$drive=[IO.Path]::GetPathRoot($base);if($drive -cne 'D:\'){throw 'DRIVE'};$phase='SPACE';$disk=[IO.DriveInfo]::new('D:\');$free=[long]$disk.AvailableFreeSpace;$total=[long]$disk.TotalSize;[Console]::Write((@{code='PASS';phase='COMPLETE';freeGiB=[math]::Floor($free/1GB);totalGiB=[math]::Floor($total/1GB)}|ConvertTo-Json -Compress))}catch{[Console]::Write((@{code='STOP';phase=$phase}|ConvertTo-Json -Compress));exit 1}`;
const result=await boundedCommand('/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(ps,'utf16le').toString('base64')],{timeout:12000,limit:8192,env:{PATH:process.env.PATH,WSL_INTEROP:process.env.WSL_INTEROP??'',WSL_DISTRO_NAME:'OLDX-Ubuntu-24.04'}});
let data={};
try{data=JSON.parse(result.stdout.replaceAll('\u0000','').trim());}catch{}
const phase=['REGISTRY','DRIVE','SPACE','COMPLETE'].includes(data.phase)?data.phase:'UNPARSEABLE';
console.log(JSON.stringify({scope:'A2C_WINDOWS_STORAGE_READONLY_DIAGNOSTIC',exitCode:Number.isInteger(result.code)?result.code:null,timedOut:result.timedOut,overflow:result.overflow,stderrPresent:!!result.stderr.trim(),phase,passed:data.code==='PASS'&&phase==='COMPLETE',freeGiB:data.code==='PASS'&&Number.isInteger(data.freeGiB)?data.freeGiB:null,totalGiB:data.code==='PASS'&&Number.isInteger(data.totalGiB)?data.totalGiB:null,a2cMarker:existsSync('/root/.oldx-step05-stage-a2c-once-20261129')?'EXISTS':'ABSENT'}));
BAJUTO_STORAGE_CHECK
```

This classifier performs a **new, narrower diagnostic**, not a repeat of the A2C runner. If marker unexpectedly EXISTS, STOP, never delete. Preflight remains unresolved until owner returns this result. Source-only36 new cases previously PASS with synthetic Docker; no real A2C probe/build acceptance yet. Step05 ACTIVE, security HOLD, production OFF/NO-GO.
