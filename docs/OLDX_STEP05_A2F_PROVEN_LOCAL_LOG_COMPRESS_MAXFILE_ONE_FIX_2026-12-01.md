# BAJUTO Step 05 — EXACT A2F runtime-start root cause: local logger compression incompatible with max-file=1 (2026-12-01 ~02:09 IST)

## First actual PROVEN root cause after repeated one-shot attempts

Owner ran the prior SHA12-verified private A2F START receipt sanitization **read-only** in WSL Root. Screenshot final JSON:

```json
{
  "check":"A2F_EXACT_LOG_ERROR",
  "verified":true,
  "sanitizedCause":"failed to initialize logging driver: compression cannot be enabled when max file count is 1 failed to start containers: <ID>",
  "dockerWrites":false
}
```

Receipt original unredacted string was checked locally against expected START stderr hash prefix `1470b564d836`. This is direct original Docker response, not speculation. **The precise *observed* failure:** Docker's per-container `local` log driver could not initialize because compression was enabled while `max-file=1`. The affected pre-created Node base-runtime container therefore never started. Docker `create` and source/full preflight passed; START exited1; state `created` / exit128 / OOM false; LOGS exited1; old cleanup path stopped because it incorrectly made successful `docker logs` a prerequisite. That first A2F one-shot marker is already **CONSUMED**, retained exact-owned stopped container presence previously verified, cleanup UNKNOWN. Neither base Node probe nor any four-role new image build/runtime completed; no scan/deploy.

## Official Docker reference

https://docs.docker.com/engine/logging/drivers/local/ documents that `local` logging driver compression is **enabled by default**, and `--log-opt compress=false` is a supported option. It also supports bounded `max-size` and `max-file` values. This is not an infrastructure shortage, a Firebase issue, a Node app startup error, or an inherently broken logging driver. The observed failure is a **specific per-container logging option incompatibility**.

## Exact code-level issue, source SHA feda69fd2f671e776e7c5c438c67e2b58aa6984e

`scripts/step05-stage-a2c-session.mjs:57` container-create flags:

```js
'--log-driver=local','--log-opt','max-size=1m','--log-opt','max-file=1'
```

`scripts/step05-four-role-candidate-support.mjs:42` `verifySessionPolicy` strictly allows only `max-size` and `max-file` and demands `max-file==='1'`. **Do NOT change create without also changing verification**: independent policy will reject the new option and consume the next one-shot.

**Preferred focused fix** (maintains the existing 1MiB bounded log limit):
- Add explicit `'--log-opt','compress=false'` to create options, retaining `--log-driver=local --log-opt max-size=1m --log-opt max-file=1`.
- Change verifier's allowed config keys to exactly `max-size`, `max-file`, `compress`; verify `compress==='false'` and previous exact size/count and all ownership/isolation/labels. Reject omitted/true compress and extraneous opts. No Docker daemon config modification or image rebuild/pull is needed for this *particular* startup blocker.
- Alternative `max-file=2` with default compression would require coordinated policy update and a 2MiB cap, but avoid dual solutions and choose the explicit no-compression/1MiB bounded policy.
- **Same consolidated source-only change:** Fix `A2CSession.container` failed-start cleanup so that `docker logs` command failure is recorded as a separate bounded diagnostic (after saving original START receipt) and **does not preclude** exact owner+ID+source+attempt+role+image+network-none/readonly/nonroot policy verification, eligible `created/exited` stopped state, nonforce exact-ID `docker rm` ACK and exact-ID inspect absence proof. Any identity ambiguity, running/unknown state or missing ACK must remain STOP/CLEANUP_UNKNOWN. Original START failure must remain FAILED even if cleanup is REMOVED. For successful Node/source probe paths, `docker logs` **must still succeed** and return validated structured outputs; no false PASS.
- Source repair should be made in **one batch** by already authenticated local Codex on `security-hardening-review`, only new/affected offline mock tests: explicit `compress=false` required, flags/no-tag drift; `compress=true`/missing option rejected, unknown log opts rejected; failed start/logs1 + legitimate exact-owned stopped cleanup path PASS cleanup but overall FAIL; foreign ID/label/running/timeout/ack/absence uncertainty fail closed; successful Node/Source `docker logs` still mandatory.
- Re-open AGENTS.md / current handoff / latest files; preserve all previous historical markers, owner dirty/untracked files and old receipts, no CI runaway or broad repeated tests. Source-only commit + handoff/receipt/Issue17. Codex running as `bajuto-dev` unprivileged; never give root, Docker group or private receipt contents. No actual Docker create/start/rm/build/npm/Grype/registry/Cloud.
- Existing **retained** A2F created container will NOT have its log settings repaired in place by changing future create options; it needs separate explicit owner-approved stopped exact-resource nonforce cleanup with removal ACK and absence proof. Do not manually restart it or alter `/var/lib/docker` logging internals. Do not reset consumed A2F marker.
- After source repair and separately consented exact retained-container cleanup, request separate fresh SHA-pinned, new one-shot local Node probe before later Mediator-first pipeline. No automatic execution approval in this document.

## Production boundary

BAJUTO Step05 ACTIVE, Security G2/G4/G8/hosted HOLD, Production OFF/NO-GO. This **does prove** a fixable A2F test container start blocker; it **does not prove** the later Node/4-role builds or production readiness.
