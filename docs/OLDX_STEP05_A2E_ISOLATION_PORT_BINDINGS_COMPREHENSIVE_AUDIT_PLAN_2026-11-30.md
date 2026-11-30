# BAJUTO Step05 — A2E first Node isolation diagnosed, consolidated audit before any A2F build

Date: 2026-11-30 ~20:58 IST. Owner read-only root WSL private receipt classifier succeeded, no Docker writes. Code base remains frozen A2E `e19abeeb3dd955c45c1e37bb38cee7f58fd0db43`, branch `security-hardening-review`.

## Exact owner screenshot

```json
{
 "check":"A2E_ISOLATION_READ_ONLY",
 "historyVerified":true,
 "marker":"EXISTS_CONSUMED",
 "savedInspectCount":2,
 "verifiedInspectCount":2,
 "firstFailedChecks":["NO_PORT_BINDINGS"],
 "lastFailedChecks":["NO_PORT_BINDINGS"],
 "primaryFailure":"A2C_ISOLATION_UNKNOWN",
 "cleanup":"UNKNOWN",
 "cleanupFailure":"A2C_ISOLATION_UNKNOWN",
 "currentOwnedContainer":"PRESENT_NOT_RUNNING",
 "dockerWrites":false
}
```

Both pinned Distroless runtime and Node builder were successfully Docker RepoDigest/platform/ID-verified in the actual consumed A2E run. First nonroot runtime Node probe `base-runtime` STOPped, and the owned container remains present but **not running**. No node version verified, no npm/source checks, no Mediator/other candidate images built. Do not rerun A2E, clear markers, delete images, manually stop/rm probe or claim cleanup success. Explicit scoped cleanup requires further owner consent and identity proof.

## Original source semantics

Frozen `scripts/step05-four-role-candidate-support.mjs`:
```js
must(state.Config.User==='65532:65532'&&...&&!h.PortBindings&&!h.Binds&&!state.Mounts?.length&&...,'ISOLATION_UNKNOWN');
```
A JavaScript empty object `{}` is truthy, so the original expression `!h.PortBindings` is **false** for a semantically EMPTY `HostConfig.PortBindings: {}`. However the earlier classifier only recorded the failing predicate key and did not print the exact value/type. Therefore the current strongest hypothesis is a representation mismatch (empty object vs null), **not yet proven** until it is seen. Real nonempty port binding or network exposure remains a serious and unacceptable security failure; never broadly relax this guard. `cleanup:UNKNOWN` is likely because the cleanup `inspect()` calls the same strict validator BEFORE safe `docker rm`, also not yet confirmed independently beyond matching error code.

## User-requested speed/accuracy plan — ONE comprehensive bounded READ-ONLY audit command, then one repair

Rather than further individual one-shot code repairs:
1. Run one self-contained **root WSL read-only aggregate audit** of existing root-owned 0600 A2E marker/summary/probe and 2 bounded saved inspect files, matching exact attempt labels, SHA-pinned source, selected runtime image, and no port binding values. Evaluate 22+ actual isolation/security/container-policy fields across first/last and current owned container, separate `HostConfig.PortBindings` null/empty-object/nonempty, `HostConfig.Binds` null/empty-list/nonempty, actual `NetworkSettings.Ports` published mapping and `PublishAllPorts` toggle, read-only/log labels/entrypoint, and saved physical D/Linux/Docker free plus pinned base success. At most ONE read-only local Docker `container inspect` of exactly historically verified owned full ID, no raw bytes/IDs/paths/logs printed.
2. Publish bounded result only `failedChecks`, type shapes, `PRESENT_NOT_RUNNING` or other presence, marker consumed and saved conditions. **No Docker run/create/start/stop/rm/build/pull, npm, package tests, network registry/SDK/Cloud or file writes**. If any ambiguous ownership or failure STOP (no bypass).
3. Codex ONE source-only A2F repair after complete audit: in `verifyContainer`, require **semantically empty** port mappings and binds (`null` or genuine empty object/list only, with explicit type) AND no published host ports; preserve strict fail for nonempty mappings, actual exposed host ports, `--publish-all`, non-none network, etc. Fix cleanup inspector's representation bug, but NEVER skip ownership/isolation checks. Add targeted tests for Docker null vs empty `{}`/`[]`, actual nonempty maps/ports and all other profile fields. Audit other downstream *synthetic-vs-actual* Docker.inspect shape truthiness assumptions in the same review. Do not rerun earlier 71/72/40/38/etc old suites.
4. If live probe remains `PRESENT_NOT_RUNNING`, implement an explicit separately owner-approved **exact-ID + attempt/scope labels + OFF/nonrunning verification** cleanup action, not a blanket Docker prune or name-only rm. Its marker and outcome are separate and durable; on any identity ambiguity stop with no deletion. Ensure cleanup is proven before any new Node probe/build.
5. In future use a separate **read-only `preflight --audit` gate** that makes no one-shot marker, captures all static/semantic/container/image/host/storage checks it can safely perform; create a new A2F marker only when necessary checks pass, then one Mediator-first local guarded operational execution. Clearly label some errors (actual container start, npm/network, Dockerfile RUN, health) as impossible to guarantee without actual controlled runtime.
6. Keep old pinned bases and prior immutable proofs/scans unchanged; no re-pulls, no production/GCP/IAM/Firebase/Cloud or CVE acceptance.

Official Docker docs: https://docs.docker.com/reference/cli/docker/container/inspect/ ; https://docs.docker.com/build/checks/ explicitly say build checks do NOT run build steps. A build configuration check cannot prove Node import/HTTP runtime or npm availability. This checkpoint is evidence + plan, not owner approval for mutation/new A2F.

Step05 ACTIVE; security G2/G4/G8/hosted HOLD; production OFF/NO-GO.
