# BAJUTO Step05 — Actual A2C owner run STOP at WSL scope BEFORE one-shot marker

Date: 2026-11-30 ~00:06 IST. Owner WSL/CMD screenshot after explicitly approved local A2C packet.

## Actual owner screenshot evidence

- New local clone: `/root/oldx-stage-a2c-source-RFKVC3j` (ephemeral/private clone; do not delete/reset), Git fetch succeeded.
- `scripts/step05-stage-a2c-once.mjs: OK` from `sha256sum -c`.
- Final JSON: `{"scope":"oldx.stage-a2c.mediator-first.v1","status":"STOP","code":"A2C_LOCAL_WSL_NODE_SCOPE","execution":"NOT_ASSERTED_CHECK_PRESERVED_A2C_MARKER","production":"OFF","security":"HOLD"}`.
- Window title `C:\Windows\system32\cmd.exe` and final prompt `C:\Users\Yasmin Parmar>` indicate control returned to Windows CMD after the wrapper; the Linux `/root` clone proves at least part of command executed under Linux/WSL. This alone does NOT identify exact failed predicate.
- Not a Docker build failure. The frozen source runner `scripts/step05-stage-a2c-once.mjs` at approved code SHA `1b8e56bcc289057ef059cfbe02a4de4560786ec4`: line 26 checks `process.platform==='linux' && process.arch==='x64' && process.getuid()===0 && process.versions.node==='24.22.3' && process.env.WSL_DISTRO_NAME==='OLDX-Ubuntu-24.04'`. This check occurs **before** `requireAbsentMarker` line 28, filesystem evidence creation at line 48, and A2C marker claim line 49. Thus THIS error path itself cannot create the A2C marker or dispatch Docker/npm builds. No owner proof of other unrelated operations.
- **Likely hypothesis, not proven:** User was instructed to run `sudo bash <<'BAJUTO_A2C'` despite existing root prompt; `sudo` environment sanitization may strip `WSL_DISTRO_NAME`. This would cause exactly the aggregated scope STOP. No source pin/Dockerfile change is justified yet.

## Safe one-next command, Windows CMD, READ-ONLY

Do NOT rerun the old A2C, delete markers, assume a wrong runtime image or change WSL config. In the current **Windows CMD** `C:\Users\Yasmin Parmar>`, invoke WSL directly, without sudo, to print only the five publicly safe scope predicates and A2C marker presence:

```cmd
wsl -d OLDX-Ubuntu-24.04 -u root -- /root/oldx-tools/node-v24.22.3-linux-x64/bin/node -e "const f=require('node:fs');console.log(JSON.stringify({platform:process.platform,arch:process.arch,uid:process.getuid?.(),node:process.versions.node,distro:process.env.WSL_DISTRO_NAME||'MISSING',a2cMarker:f.existsSync('/root/.oldx-step05-stage-a2c-once-20261129')?'EXISTS':'ABSENT'}))"
```

This is a **single read-only environment check**; no GitHub clone, npm, Docker, cloud, markers, writes, registry GETs, logs, token material, project APIs, builds, scans, or cleanup. If Windows launcher fails or is unavailable STOP. The A2C check remains unresolved until user output. Do not proceed to any fresh execution without reviewing these results; prior authorisation was for once and actual wrapper failed.

**Status:** A2C source-only36 focused tests PASS (synthetic transport) historically; first owner A2C execution exited before its true one-shot marker because of local environment scope guard; all preflight Docker checks and builds remain NOT_RUN. Step05 ACTIVE/security HOLD/production OFF; old H2A* markers/proofs unaffected.
