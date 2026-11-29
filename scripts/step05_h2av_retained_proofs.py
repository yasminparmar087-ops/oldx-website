"""H2AV retained H2AU cryptographic evidence gate. No auth/SDK/network/commands."""
from __future__ import annotations
import hashlib,json,os,re,stat
from pathlib import Path
from step05_h2am_acceptance_support import Stop,read_private,digest,scan_report
from step05_h2ao_oci_identity import object_json,manifest_config,config_bytes,config_contract,hashed
PARENT_SHA="909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1"
PARENT_SCOPE="oldx.h2au.four-proofs.corrected-runtime.v1"
AUTH_SCOPE="oldx.h2au.supported-user-auth-and-guarded-reader.v1"
RUNTIME_SCOPE="oldx.h2au.corrected-child-config-selective.v1"
AM_SHA="99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f"
REPORT_SHA="e89c68fb7838173cbcca4ac3c365584e63a370480867961ac866065bbe6e3f92"
MED_CONFIG="sha256:44c8657a5aad46d7aa1192e73af0a338200c61720f47b0ebe8d19faa3613f1e2"
AU_SOURCE_SHA="dfe1868fc549eb7036f1a8b18e181d3f4d60b30d1a2a7b2846cc100b24116ecf"
AU_RUNTIME_SHA="5eee47f9c746122e4ae5c1b1114bab3eb695cdb026463eb9f99ef5cd774c1b58"
def need(ok,code):
    if not ok:raise Stop(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def plan(refs):return sha(json.dumps({"scope":RUNTIME_SCOPE,"refs":refs,"priorSummary":AM_SHA},sort_keys=True).encode())
def absent(path):
    need(not path.exists() and not path.is_symlink(),"H2AV_PRIOR_RUNTIME_OR_SCAN_ATTEMPT_FOUND")
def verify(root,refs,pins,historic_raw):
    root=Path(root);parent_dir=root/"oldx-h2au-recovery-20261129";snapshots={}
    for path in (parent_dir,parent_dir/"proofs"):
        s=path.stat(follow_symlinks=False)
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"H2AV_PRIOR_PROOF_DIRECTORY_OWNER_MODE")
    def read(path,cap):
        raw=read_private(path,cap);snapshots[str(path)]=sha(raw);return raw
    def obj(path,cap=8192):return object_json(read(path,cap))
    raw=read(parent_dir/"summary.json",131072)
    need(sha(raw)==PARENT_SHA,"H2AV_PRIOR_PARENT_SHA_DRIFT")
    parent=object_json(raw)
    need(parent.get("scope")==PARENT_SCOPE and parent.get("outcome")=="STOP_NO_AUTOMATIC_RETRY" and
         parent.get("failureCode")=="H2AO_STOP_NO_RETRY" and parent.get("security")=="HOLD" and
         parent.get("production")=="OFF_NO_GO" and parent.get("mediatorScan")=="HISTORICAL_57_NO_RESCAN",
         "H2AV_PRIOR_PARENT_NOT_EXACT_RUNTIME_STOP")
    handoff=parent.get("handoff")
    need(isinstance(handoff,dict) and handoff.get("status")=="STOP" and
         type(handoff.get("exitCode")) is int and handoff["exitCode"]==2 and
         handoff.get("timedOutOrOutputLimit") is False and handoff.get("outcome")=="UNKNOWN" and
         re.fullmatch(r"[a-f0-9]{64}",handoff.get("outputSha256","")) is not None,"H2AV_PRIOR_CHILD_RESULT_DRIFT")
    need(obj(parent_dir/"private-h2au-runtime-child-result.json",4096)==handoff,"H2AV_PRIOR_CHILD_RESULT_MISMATCH")
    log=read(parent_dir/"private-h2au-runtime-output.log",65536)
    need(sha(log)==handoff["outputSha256"],"H2AV_PRIOR_RUNTIME_LOG_SHA_DRIFT")
    paths=re.findall(rb"^H2AU_RUNTIME_PRIVATE_EVIDENCE=(/root/oldx-h2au-runtime-selective-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8})$",log,re.M)
    hashes=re.findall(rb"^H2AU_RUNTIME_SUMMARY_SHA256=([a-f0-9]{64})$",log,re.M)
    need(len(paths)==len(hashes)==1,"H2AV_PRIOR_RUNTIME_ANCHORED_RECORDS_AMBIGUOUS")
    # Only the fixed basename from verified log may address a prior directory.
    basename=paths[0].decode().split("/")[-1];prior=root/basename
    need(prior.is_dir() and not prior.is_symlink() and prior.stat().st_uid==os.geteuid() and not prior.stat().st_mode&0o077,"H2AV_PRIOR_RUNTIME_DIRECTORY")
    child_raw=read(prior/"summary.json",131072)
    need(sha(child_raw)==hashes[0].decode(),"H2AV_PRIOR_RUNTIME_SUMMARY_SHA_DRIFT")
    child=object_json(child_raw);failure=child.get("failure",{});detail=failure.get("detail",{})
    need(child.get("scope")==RUNTIME_SCOPE and child.get("planDigest")==plan(refs) and
         child.get("outcome")=="STOP_PARTIAL_NO_AUTOMATIC_RETRY" and failure.get("code")=="COMMAND_FAILED" and
         detail.get("stage")=="EXISTING_DB" and type(detail.get("exitCode")) is int and detail["exitCode"]==-9 and
         detail.get("timedOut") is True and detail.get("truncated") is True,"H2AV_PRIOR_NOT_EXACT_DB_TIMEOUT")
    command=obj(prior/"command-0002.json",262144)
    need(command.get("stage") in ("grype db status","[PRIVATE_PATH] db status") and command.get("exitCode")==-9 and
         command.get("timedOut") is True and command.get("reason")=="TIMEOUT" and command.get("truncated") is True and
         type(command.get("elapsedMs")) is int and command["elapsedMs"]>=30000,"H2AV_PRIOR_DB_COMMAND_CAUSE_DRIFT")
    source=obj(prior/"source-hashes.json")
    need(source.get("step05_h2au_recovery_runtime_once_20261129.py")==AU_RUNTIME_SHA,"H2AV_PRIOR_RUNTIME_SOURCE_DRIFT")
    for name in ("step05_h2am_acceptance_support.py","step05_h2am_selective_acceptance_once_20261128.py","step05_h2ao_oci_identity.py"):
        need(source.get(name)==sha(Path(__file__).with_name(name).read_bytes()),"H2AV_PRIOR_FROZEN_DEPENDENCY_SHA_DRIFT")
    pre=obj(root/".oldx-step05-h2au-runtime-local-readonly-preflight-once-20261129")
    attempt=pre.get("attempt")
    need(pre.get("started") is True and pre.get("scope")==plan(refs) and
         isinstance(attempt,str) and re.fullmatch(r"[a-f0-9]{32}",attempt) is not None and basename.endswith("-"+attempt[:8]),"H2AV_PRIOR_PREFLIGHT_MARKER_DRIFT")
    for name in (".oldx-step05-h2au-runtime-selective-continuation-once-20261129",
                 ".oldx-step05-h2au-runtime-one-mediator-manifest-get-once-20261129",
                 ".oldx-step05-h2au-runtime-image-evidence-20261129"):absent(root/name)
    absent(prior/"preflight.json")
    for role in pins:
        for name in (role+"-scan.json",role+"-runtime.json",role+"-grype.json",role+"-identity.json"):absent(prior/name)
    own_pre=obj(root/".oldx-step05-h2au-source-preflight-once-20261129")
    auth=obj(root/".oldx-step05-h2au-supported-owner-auth-once-20261129")
    reader=obj(root/".oldx-step05-h2au-sdk-free-reader-once-20261129")
    need(own_pre.get("scope")==AUTH_SCOPE and own_pre.get("phase")=="PREFLIGHT_CONSUMED" and own_pre.get("sourceSha256")==AU_SOURCE_SHA and
         auth.get("scope")==AUTH_SCOPE and auth.get("sourceSha256")==AU_SOURCE_SHA and
         auth.get("approvals")==["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"] and
         isinstance(auth.get("attempt"),str) and re.fullmatch(r"[a-f0-9]{32}",auth["attempt"]) is not None and
         reader=={"scope":AUTH_SCOPE,"attempt":auth["attempt"],"phase":"GUARDED_CACHE_READ_ONCE"},"H2AV_PRIOR_AUTH_READER_MARKERS_DRIFT")
    need(obj(parent_dir/"auth-result.json")=={"scope":AUTH_SCOPE,"attempt":auth["attempt"],"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"},"H2AV_PRIOR_AUTH_RESULT_DRIFT")
    marker=obj(root/".oldx-step05-h2au-four-child-proofs-once-20261129")
    need(marker=={"scope":PARENT_SCOPE,"refs":refs,"evidence":str(parent_dir)},"H2AV_PRIOR_PROOF_MARKER_DRIFT")
    need(set(parent.get("roles",{}))==set(pins),"H2AV_FOUR_ROLE_PROOFS_REQUIRED")
    manifests={}
    for role in pins:
        value=parent["roles"][role];receipt=obj(parent_dir/(role+"-receipt.json"),8192)
        need(value==receipt and value.get("status")=="COMPLETE" and value.get("ref")==refs[role] and
             type(value.get("requestCount")) is int and value["requestCount"]==1 and
             type(value.get("httpStatus")) is int and value["httpStatus"]==200 and value.get("persisted") is True and
             value.get("rawFile")==role+"-child-manifest.json" and value.get("rawSha256")==pins[role][1],"H2AV_ROLE_RECEIPT_DRIFT")
        raw=read(parent_dir/"proofs"/(role+"-child-manifest.json"),524288)
        m=manifest_config(raw,refs[role])
        need(value.get("canonicalConfigDigest")==m["config"]["digest"],"H2AV_ROLE_CONFIG_DESCRIPTOR_DRIFT")
        manifests[role]=raw
    need(sha(historic_raw)==REPORT_SHA,"H2AV_HISTORICAL_MEDIATOR_REPORT_SHA_DRIFT_NO_RESCAN")
    report=object_json(historic_raw);target=report.get("source",{}).get("target",{})
    need(target.get("userInput") in (refs["mediator"],"docker:"+refs["mediator"]) and target.get("imageID")==MED_CONFIG,
         "H2AV_HISTORICAL_MEDIATOR_REF_DRIFT")
    decoded=config_bytes(report);m=manifest_config(manifests["mediator"],refs["mediator"])
    need(hashed(decoded)==MED_CONFIG and len(decoded)==32372 and m["config"]["digest"]==MED_CONFIG and
         m["config"]["size"]==32372,"H2AV_MEDIATOR_CHILD_HISTORICAL_CONFIG_UNBOUND")
    config_contract(decoded,"mediator");scan_report(historic_raw,refs["mediator"],image_id=MED_CONFIG,historical=True)
    return {"manifests":manifests,"snapshots":snapshots,"priorDirectory":prior,"parentSha256":PARENT_SHA,
            "runtimeSummarySha256":sha(child_raw),"proofSha256":{r:sha(raw) for r,raw in manifests.items()}}
