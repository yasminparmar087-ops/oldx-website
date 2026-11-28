#!/usr/bin/env python3
"""ADDITIVE H2AQ only. Default OFF; never invokes frozen H2AP/H2AO entrypoints."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,os,platform,re,secrets,shutil,subprocess,sys,time,urllib.request,urllib.error
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path("/root")
SCOPE="oldx.h2aq.four-proofs.corrected-runtime.v1"
MARKER=ROOT/".oldx-step05-h2aq-four-child-proofs-once-20261129"
VERIFIED_AM_SHA="99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f"
ENGINE="scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py"
ENGINE_BLOB="cfbb37d59603dd6cab1abe44a266380f4df00aa6"
TOKEN_BLOB="5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163"
RUNTIME="scripts/step05_h2aq_corrected_runtime_once_20261129.py"
RUNTIME_BLOB="23c4fd5edf35799522361b69d1dc9d04a0be8e39"
RUNTIME_SOURCE="fbec48006b7bf19748b4a4e2046c2a9a730fdd61"
OLD_AP_EVIDENCE=ROOT/"oldx-h2ap-proofs-20261128T195645Z-9b92c299"
LEGACY=(
 ".oldx-step05-h2ap-four-child-manifests-and-h2ao-once-20261129",
 ".oldx-step05-h2ao-selective-continuation-once-20261129",
 ".oldx-step05-h2ao-local-readonly-preflight-once-20261129",
 ".oldx-step05-h2ao-one-mediator-manifest-get-once-20261129",
 ".oldx-step05-h2ao-image-evidence-20261129")
RUNTIME_NAMES=(
 ".oldx-step05-h2aq-runtime-selective-continuation-once-20261129",
 ".oldx-step05-h2aq-runtime-local-readonly-preflight-once-20261129",
 ".oldx-step05-h2aq-runtime-one-mediator-manifest-get-once-20261129",
 ".oldx-step05-h2aq-runtime-image-evidence-20261129")
class Stop(Exception):
    def __init__(self,code):self.code=code;super().__init__(code)
def need(ok,code):
    if not ok:raise Stop(code)
def gitblob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def pin64(value):
    need(isinstance(value,str) and re.fullmatch(r"[a-f0-9]{64}",value) is not None,"H2AQ_PIN_NOT_64_HEX")
    return value
def fresh(include_parent=True):
    for name in LEGACY+RUNTIME_NAMES:
        p=ROOT/name;need(not p.exists() and not p.is_symlink(),"H2AQ_LEGACY_OR_NEW_ATTEMPT_NO_REPLAY")
    if include_parent:need(not MARKER.exists() and not MARKER.is_symlink(),"H2AQ_ATTEMPT_ALREADY_CONSUMED")
def load_file(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def engine():
    p=Path(__file__).resolve().parents[1]/ENGINE
    need(not p.is_symlink() and gitblob(p.read_bytes())==ENGINE_BLOB,"H2AQ_FROZEN_ENGINE_DRIFT")
    return load_file(p,"h2aq_frozen_proof_library")
def prior_ap(ap):
    # The old displayed AP checksum is unreconciled. Use the exact deterministic
    #269-byte failure serialization of the immutable source + owner-attested fields,
    # not its earlier unverified copied expectation; never rewrite the old receipt.
    expected={"scope":ap.SCOPE,"roles":{},"handoff":{"status":"NOT_ATTEMPTED"},
        "outcome":"STOP_NO_AUTOMATIC_RETRY","failureCode":"PRIOR_H2AM_SUMMARY_SHA_DRIFT",
        "security":"HOLD","production":"OFF_NO_GO"}
    canonical=(json.dumps(expected,sort_keys=True,indent=2)+"\n").encode()
    raw=ap.private_read(OLD_AP_EVIDENCE/"summary.json",4096)
    need(raw==canonical,"H2AQ_OLD_AP_PREWRITE_RECEIPT_UNRECONCILED")
    for role in ap.PINS:
        for p in (OLD_AP_EVIDENCE/"proofs"/(role+"-child-manifest.json"),
                  OLD_AP_EVIDENCE/(role+"-receipt.json")):
            need(not p.exists() and not p.is_symlink(),"H2AQ_OLD_AP_ROLE_ATTEMPT_FOUND")
    return {str(OLD_AP_EVIDENCE/"summary.json"):ap.sha(raw)}
def verify_bundle(ap,bundle):
    ap.verify_bundle(bundle)
    need(gitblob(ap.private_read(bundle/RUNTIME,100000))==RUNTIME_BLOB,"H2AQ_CORRECTED_RUNTIME_BLOB_DRIFT")
def prepare_runtime(ap,bundle):
    local=Path(__file__).resolve().parents[1]/RUNTIME
    if local.exists():
        need(not local.is_symlink(),"H2AQ_RUNTIME_SYMLINK");raw=local.read_bytes()
    else:
        url="https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/"+RUNTIME_SOURCE+"/"+RUNTIME
        try:
            with ap.opener().open(urllib.request.Request(url,headers={"Accept-Encoding":"identity"}),timeout=10) as response:
                need(response.status==200 and response.headers.get("Content-Encoding","identity")=="identity","H2AQ_SOURCE_HTTP")
                raw=ap.read_body(response,100000)
        except (urllib.error.URLError,TimeoutError,OSError):raise Stop("H2AQ_SOURCE_GET_FAILED_NO_RETRY") from None
    need(gitblob(raw)==RUNTIME_BLOB,"H2AQ_RUNTIME_SOURCE_BLOB_DRIFT")
    ap.write_new(bundle/RUNTIME,raw);verify_bundle(ap,bundle)
    sys.path.insert(0,str(bundle/"scripts"))
    runtime=load_file(bundle/RUNTIME,"h2aq_corrected_runtime")
    need(pin64(runtime.AM_SUMMARY_SHA)==VERIFIED_AM_SHA,"H2AQ_HISTORY_PIN_NOT_OWNER_VERIFIED")
    return runtime,sys.modules["step05_h2ao_oci_identity"]
def proof_class(ap):
    class Proofs(ap.Workflow):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs);self.summary["scope"]=SCOPE
        def acquire(self,token):
            # Never accept token in marker/receipt/env/argv. Exclusive one-shot before request.
            ap.write_new(self.marker,(json.dumps({"scope":SCOPE,"refs":ap.REFS,"evidence":str(self.evidence)})+"\n").encode())
            self.summary["outcome"]="ATTEMPT_CONSUMED";self.save()
            for role in ap.PINS:
                status={"status":"ATTEMPTED","ref":ap.REFS[role],"requestCount":1,"httpStatus":None}
                self.summary["roles"][role]=status
                ap.receipt(self.evidence/(role+"-receipt.json"),status);self.save()
                try:
                    raw,headers=self.fetch(role,token)
                    status["httpStatus"]=headers["status"];ap.need(headers["status"]==200,"HTTP_STATUS_NOT_200")
                    ap.need(isinstance(raw,bytes) and 0<len(raw)<=524288,"HTTP_BODY_SIZE_INVALID")
                    file=self.proofs/(role+"-child-manifest.json");ap.write_new(file,raw)
                    status.update(rawFile=file.name,rawSha256=ap.sha(raw))
                    manifest=self.identity.manifest_config(raw,ap.REFS[role])
                    ap.need(headers["type"].split(";")[0].strip()==manifest["mediaType"],"HTTP_MEDIA_TYPE_MISMATCH")
                    ap.need(headers["digest"] is None or headers["digest"]==ap.REFS[role].rsplit("@",1)[1],"HTTP_DIGEST_HEADER_MISMATCH")
                    if role=="mediator":ap.mediator_config(self.historic,manifest,self.identity)
                    status.update(status="COMPLETE",canonicalConfigDigest=manifest["config"]["digest"],persisted=True)
                    ap.receipt(self.evidence/(role+"-receipt.json"),status);self.save()
                except Exception as e:
                    status.update(status="FAILED",failureCode=getattr(e,"code",type(e).__name__),
                        httpStatus=getattr(e,"status",None) or status["httpStatus"])
                    # A receipt-write error must not trigger another request or handoff.
                    try:ap.receipt(self.evidence/(role+"-receipt.json"),status);self.save()
                    except OSError:pass
                    raise
            self.summary["outcome"]="FOUR_PROOFS_COMPLETE";self.save()
        def handoff(self,bundle,approved,invoke):
            verify_bundle(ap,bundle)
            return super().handoff(bundle,approved,invoke)
    return Proofs
def invoke_runtime(ap,bundle,proofs,evidence):
    command=[sys.executable,"-B",str(bundle/"scripts/step05_h2aq_corrected_runtime_once_20261129.py"),
        "--manifest-directory",str(proofs),"--execute-h2ao-once","--owner-approved-selective-off-only"]
    # Deliberately NO optional GET flag or token-FD. Empty auth environment.
    env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}
    log=evidence/"private-h2aq-runtime-output.log";p=None;timed=False
    with open(log,"xb") as out:
        os.chmod(log,0o600)
        try:
            p=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=out,stderr=out,env=env)
            deadline=time.monotonic()+4200
            while p.poll() is None:
                if time.monotonic()>deadline or log.stat().st_size>65536:
                    timed=True;p.kill();break # Own CLI only; never clean unknown Docker resources.
                time.sleep(0.1)
            p.wait(timeout=5)
        except (OSError,subprocess.TimeoutExpired):raise ap.Stop("H2AQ_RUNTIME_CHILD_STATE_UNKNOWN_NO_RETRY") from None
        finally:out.flush();os.fsync(out.fileno())
    result={"status":"STOP" if timed or p.returncode else "RETURNED","exitCode":p.returncode,"timedOutOrOutputLimit":timed,
        "outputSha256":ap.sha(ap.private_read(log,131072)),"outcome":"UNKNOWN"}
    ap.receipt(evidence/"private-h2aq-runtime-child-result.json",result)
    if timed or p.returncode:return result
    text=ap.private_read(log,65536).decode("utf8","replace")
    paths=re.findall(r"^H2AQ_RUNTIME_PRIVATE_EVIDENCE=(/root/oldx-h2aq-runtime-selective-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8})$",text,re.M)
    hashes=re.findall(r"^H2AQ_RUNTIME_SUMMARY_SHA256=([a-f0-9]{64})$",text,re.M)
    ap.need(len(paths)==len(hashes)==1,"H2AQ_RUNTIME_SUMMARY_LOCATION_NOT_VERIFIED")
    raw=ap.private_read(Path(paths[0])/"summary.json")
    ap.need(ap.sha(raw)==hashes[0],"H2AQ_RUNTIME_SUMMARY_SHA_MISMATCH")
    summary=json.loads(raw)
    ap.need(summary.get("scope")=="oldx.h2aq.corrected-child-config-selective.v1" and
         set(summary.get("roles",{}))==set(ap.PINS) and
         all(v.get("runtime")=="COMPLETE" and v.get("scan")=="COMPLETE" for v in summary["roles"].values()),
         "H2AQ_RUNTIME_COMPLETE_ROLE_EVIDENCE_MISSING")
    return {**result,"status":"COMPLETE_OFF_EVIDENCE","outcome":summary.get("outcome"),"summarySha256":hashes[0]}

def cli(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner-approved-h2aq-four-proofs-once",action="store_true")
    parser.add_argument("--owner-approved-h2aq-corrected-runtime-once",action="store_true")
    args=parser.parse_args(argv)
    if not args.owner_approved_h2aq_four_proofs_once or not args.owner_approved_h2aq_corrected_runtime_once:
        print("H2AQ=OFF_NEW_ACTION_SPECIFIC_OWNER_APPROVAL_REQUIRED");return 0
    need(platform.system()=="Linux" and "microsoft" in platform.release().lower() and os.geteuid()==0,"H2AQ_OWNER_ROOT_WSL_REQUIRED")
    os.umask(0o077);fresh();pin64(VERIFIED_AM_SHA)
    ap=engine()
    evidence=ROOT/("oldx-h2aq-proofs-"+time.strftime("%Y%m%dT%H%M%SZ",time.gmtime())+"-"+secrets.token_hex(4))
    evidence.mkdir(mode=0o700);workflow=None;token=None
    try:
        bundle=ap.prepare_bundle(evidence);runtime,identity=prepare_runtime(ap,bundle)
        runtime.owner_scope()
        historic,_old,snapshots=runtime.history() # SAME semantic gates, corrected64 pin.
        snapshots.update(prior_ap(ap))
        runtime.old.proposal_check(ap.private_read(bundle/"deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json"))
        need(runtime.REFS==ap.REFS,"H2AQ_ROLE_PIN_DRIFT")
        runtime.private_dir(runtime.DB)
        need(shutil.disk_usage(ROOT).free>=4*1024**3,"H2AQ_DISK_BELOW_4_GIB")
        for value in (shutil.which("docker"),str(runtime.GRYPE)):
            need(value is not None,"H2AQ_NATIVE_TOOL_MISSING");p=Path(value).resolve()
            need(p.stat().st_uid==0 and not p.stat().st_mode&0o022 and os.access(p,os.X_OK),"H2AQ_NATIVE_TOOL_OWNER_MODE")
            with p.open("rb") as f:need(f.read(4)==b"\x7fELF","H2AQ_NATIVE_TOOL_NOT_ELF")
        helper=Path(__file__).with_name("step05_h2ap_cached_owner_token.py")
        need(gitblob(helper.read_bytes())==TOKEN_BLOB,"H2AQ_FROZEN_TOKEN_HELPER_DRIFT")
        token=ap.load_token(helper) # Unchanged cached-only/no-refresh helper.
        fresh()
        for p,value in snapshots.items():need(ap.sha(ap.private_read(p))==value,"H2AQ_OLD_EVIDENCE_CHANGED")
        ap.receipt(evidence/"source-and-preflight.json",{"scope":SCOPE,"correctedRuntimeBlob":RUNTIME_BLOB,
            "correctedRuntimeSource":RUNTIME_SOURCE,"correctedAmSummarySha":VERIFIED_AM_SHA,"frozenEngineBlob":ENGINE_BLOB,
            "frozenTokenBlob":TOKEN_BLOB,"oldEvidenceSha256":snapshots})
        workflow=proof_class(ap)(evidence,MARKER,identity,historic)
        try:workflow.acquire(token)
        finally:token=None
        workflow.verify_proofs();verify_bundle(ap,bundle);fresh(include_parent=False)
        for p,value in snapshots.items():need(ap.sha(ap.private_read(p))==value,"H2AQ_OLD_EVIDENCE_CHANGED")
        workflow.handoff(bundle,args.owner_approved_h2aq_corrected_runtime_once,
            lambda b,p,e:invoke_runtime(ap,b,p,e))
        return 0
    except Exception as error:
        state=workflow.summary if workflow else {"scope":SCOPE,"roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
        state.update({"outcome":"STOP_NO_AUTOMATIC_RETRY","failureCode":getattr(error,"code",type(error).__name__),
            "security":"HOLD","production":"OFF_NO_GO"})
        ap.receipt(evidence/"summary.json",state);return 2
    finally:
        token=None
        print("H2AQ_SUMMARY_SHA256="+ap.sha(ap.private_read(evidence/"summary.json")))
        print("H2AQ_PRIVATE_EVIDENCE="+str(evidence))
        print("H2AQ_PRODUCTION=OFF_NO_GO_NO_CVE_ACCEPTANCE")
if __name__=="__main__":
    try:sys.exit(cli())
    except Exception as error:
        print("H2AQ_STOP="+getattr(error,"code",type(error).__name__));sys.exit(2)
