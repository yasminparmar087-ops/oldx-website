#!/usr/bin/env python3
"""H2AT recovery: three NEW approvals, supported SDK auth, guarded reader, four proofs, OFF runtime."""
from __future__ import annotations
import argparse,configparser,datetime,hashlib,importlib.util,json,os,platform,re,select,secrets,shutil,signal,stat,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path("/root")
SCOPE="oldx.h2at.four-proofs.corrected-runtime.v1"
AUTH_SCOPE="oldx.h2at.supported-user-auth-and-guarded-reader.v1"
AUTH_MARKER=ROOT/".oldx-step05-h2at-supported-owner-auth-once-20261129"
CHILD_MARKER=ROOT/".oldx-step05-h2at-sdk-free-reader-once-20261129"
PROOF_MARKER=ROOT/".oldx-step05-h2at-four-child-proofs-once-20261129"
EVIDENCE=ROOT/"oldx-h2at-recovery-20261129"
AS_RECEIPT_SHA="95dff1c8844ad758d8bc4b085f8ea91e6d7e1477ea447b2cfc45055eafaeeb56"
RUNTIME_PATH="scripts/step05_h2at_recovery_runtime_once_20261129.py"
RUNTIME_BLOB="80c0544ce4a2ef835fea6f82b63ff654ed3c45be"
BLOBS={
 "scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py":"e62a557ab837cc7edd56e0d5dd6bc2818e8d91c6",
 "scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py":"ff0d90b05a5143e9ad20f1877af6e33cbd17dddd",
 "scripts/step05_h2ap_cached_owner_token.py":"5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163",
 "scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py":"5e000710968971fe27820162a0120b7476fac38d",
 "scripts/step05_h2aq_corrected_runtime_once_20261129.py":"23c4fd5edf35799522361b69d1dc9d04a0be8e39",
 "scripts/step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129.py":"cfbb37d59603dd6cab1abe44a266380f4df00aa6",
 "scripts/step05_h2ao_selective_continuation_once_20261129.py":"5db17708caad89f0c49502eb343c71f3120b1260",
 "scripts/step05_h2ao_oci_identity.py":"b7f7eb42ba4a72fb6959ca06e52cff55b3b30ae5",
 "scripts/step05_h2am_acceptance_support.py":"b9b57daa9a5b5f0304afc9cfc758630793454c07",
 "scripts/step05_h2am_selective_acceptance_once_20261128.py":"3adfb06ca66d6175f089ea797df21ca767779cca",
 "deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json":"c1cfcfa2f224e9a47dd6e896730c73e927b9b483",
 RUNTIME_PATH:RUNTIME_BLOB}
SDK_EXTRA={
 "lib/googlecloudsdk/core/log.py":"ae445dcba7e46c2f6d5952a3268d308558cf706a5b43cb9db51e6ef757009002",
 "lib/googlecloudsdk/core/properties/sections/core.py":"b39130b9a18b53d2b85ffc78af5902ce4974dc34e646546d9de9109b6f68a64c",
 "lib/gcloud.py":"c8acc602cebef4ca64ecfdb4f531718dd2dce85a86c735a52530f9555eb02962",
 "lib/surface/auth/print_access_token.py":"22e43b3414f939ad40656e53a105fa898b0e450fdf31adf303f978932633265d",
 "lib/googlecloudsdk/command_lib/auth/auth_util.py":"f9991b16c3207c4765f3cac9bd4dfbccb743820e793f53b68bc14fe74cbf7418"}
class Stop(Exception):
    def __init__(self,code="H2AT_PREFLIGHT_STOP"):self.code=code;super().__init__(code)
def need(ok,code="H2AT_PREFLIGHT_STOP"):
    if not ok:raise Stop(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def verify_sources(base):
    for name,expected in BLOBS.items():
        p=base/name;need(not p.is_symlink() and blob(p.read_bytes())==expected,"H2AT_SOURCE_DRIFT")
def libraries():
    base=Path(__file__).resolve().parents[1];verify_sources(base)
    reader=load(base/"scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py","h2at_reader_library")
    ar,helper=reader.dependencies()
    aq=load(base/"scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py","h2at_aq_library")
    ap=aq.engine() # immutable library only; NO old entrypoint or token helper execution
    return base,reader,ar,helper,aq,ap
def unused():
    runtime=[ROOT/name for name in (
        '.oldx-step05-h2at-runtime-selective-continuation-once-20261129',
        '.oldx-step05-h2at-runtime-local-readonly-preflight-once-20261129',
        '.oldx-step05-h2at-runtime-one-mediator-manifest-get-once-20261129',
        '.oldx-step05-h2at-runtime-image-evidence-20261129')]
    for p in (AUTH_MARKER,CHILD_MARKER,PROOF_MARKER,EVIDENCE,*runtime):
        need(not p.exists() and not p.is_symlink(),"H2AT_ATTEMPT_ALREADY_CONSUMED")
def history(reader,ar,aq):
    reader.prior(ar);ar.prior_state() # exact original no-role AQ stop + old AP/AO/AQ barriers
    raw=ar.private_read(reader.EVIDENCE/"receipt.json")
    need(sha(raw)==AS_RECEIPT_SHA,"H2AT_AS_RECEIPT_DRIFT")
    value=json.loads(raw)
    need(value=={**reader.packet("CACHE_EXPIRED_OR_INSUFFICIENT"),"scope":reader.SCOPE,
        "sourceSha256":value.get("sourceSha256"),"sdkSourceHashes":value.get("sdkSourceHashes"),
        "helperBlob":reader.HELPER_BLOB,"guardBlob":reader.GUARD_BLOB,"priorReceiptSha256":reader.AR_RECEIPT_SHA},
        "H2AT_AS_RESULT_DRIFT")
    need(value["sourceSha256"]==sha(Path(reader.__file__).read_bytes()) and value["sdkSourceHashes"]==
        {"store":reader.SDK_SOURCE["lib/googlecloudsdk/core/credentials/store.py"],
         "creds":reader.SDK_SOURCE["lib/googlecloudsdk/core/credentials/creds.py"]},"H2AT_AS_SOURCE_DRIFT")
    parent=json.loads(ar.private_read(reader.MARKER));child=json.loads(ar.private_read(reader.CHILD_MARKER))
    need(parent.get("scope")==child.get("scope")==reader.SCOPE and parent.get("attempt")==child.get("attempt") and
         re.fullmatch(r"[a-f0-9]{32}",parent.get("attempt","")) is not None and
         parent.get("sourceSha256")==value["sourceSha256"] and parent.get("helperBlob")==reader.HELPER_BLOB and
         parent.get("guardBlob")==reader.GUARD_BLOB,"H2AT_AS_CONSUMED_MARKERS_DRIFT")
    # Snapshot raw bytes, not tokens/credential stores.
    paths=(reader.EVIDENCE/"receipt.json",reader.MARKER,reader.CHILD_MARKER,
           ar.EVIDENCE/"receipt.json",ar.MARKER,ar.CHILD_MARKER,ar.PRIOR/"summary.json")
    return {str(p):sha(ar.private_read(p)) for p in paths}
def config_scope(reader,ar,helper):
    reader.owner_scope(ar,helper)
    cfg=configparser.ConfigParser(interpolation=None)
    cfg.read_string(ar.private_read(helper.CONFIG/"configurations/config_default",16384).decode())
    need(not cfg.defaults(),"H2AT_CONFIG_OVERRIDES_UNSUPPORTED")
    # Do not guess safety of proxy, endpoint, certificate, auth or logging overrides.
    allowed={"core":{"account","project","universe_domain","disable_usage_reporting"},
             "auth":{"impersonate_service_account","credential_file_override","access_token_file","token_host","client_id","client_secret"}}
    for section in cfg.sections():
        need(section in allowed and set(cfg[section])<=allowed[section],"H2AT_CONFIG_OVERRIDES_UNSUPPORTED")
    return {str(helper.CONFIG/"active_config"):sha(ar.private_read(helper.CONFIG/"active_config",200)),
            str(helper.CONFIG/"configurations/config_default"):sha(ar.private_read(helper.CONFIG/"configurations/config_default",16384))}
def unchanged(ar,snapshots):
    for p,expected in snapshots.items():need(sha(ar.private_read(Path(p)))==expected,"H2AT_PROTECTED_EVIDENCE_OR_CONFIG_CHANGED")
def native(path):
    path=path.resolve(strict=True);s=path.stat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and os.access(path,os.X_OK),"H2AT_NATIVE_TOOL_UNTRUSTED")
    with path.open("rb") as f:need(f.read(4)==b"\x7fELF","H2AT_NATIVE_ELF_REQUIRED")
    return path
def sdk_contract(reader,helper):
    reader.source_contract(helper)
    for rel,expected in SDK_EXTRA.items():
        p=helper.SDK/rel
        need(not p.is_symlink() and sha(p.read_bytes())==expected,"H2AT_SDK_SOURCE_DRIFT")
    python=native(helper.SDK/"platform/bundledpythonunix/bin/python3")
    need(python.is_relative_to(helper.SDK.resolve(strict=True)),"H2AT_SDK_PYTHON_OUTSIDE_ISOLATED_SDK")
    return python
def auth_spec(helper,python):
    # Supported CLI, cached USER only. No login/force/scopes/lifetime/ADC/impersonation.
    command=[str(python),"-B",str(helper.SDK/"lib/gcloud.py"),"auth","print-access-token",
        "--account="+helper.OWNER,"--project=oldx-staging","--configuration=default",
        "--quiet","--format=none","--verbosity=none"]
    env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1",
         "CLOUDSDK_CONFIG":str(helper.CONFIG),"CLOUDSDK_ACTIVE_CONFIG_NAME":"default",
         "CLOUDSDK_CORE_CHECK_GCE_METADATA":"false","GCE_METADATA_DISABLED":"true",
         "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING":"true","CLOUDSDK_CORE_DISABLE_FILE_LOGGING":"true",
         "CLOUDSDK_CORE_LOG_HTTP":"false","CLOUDSDK_CORE_USER_OUTPUT_ENABLED":"false","CLOUDSDK_CORE_MAX_LOG_DAYS":"0",
         "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK":"true"}
    return command,env
def preauth_user_metadata(reader,helper):
    # Metadata ONLY, no access token or SDK: establish existing USER association
    # before permitting a supported SDK command to refresh any stored identity.
    path=helper.CONFIG/"credentials.db"
    reader.no_sidecars(path);before=reader.metadata(path)
    connection=reader.open_cache(path,"credentials",reader.CREDENTIAL_COLUMNS)
    try:reader.user_row(connection,helper.OWNER)
    finally:connection.close()
    reader.no_sidecars(path)
    need(reader.metadata(path)==before,"H2AT_USER_METADATA_CHANGED_BEFORE_AUTH")
def supported_auth(helper,python):
    command,env=auth_spec(helper,python)
    p=None
    try:
        p=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            env=env,shell=False,start_new_session=True)
        try:code=p.wait(timeout=90)
        except subprocess.TimeoutExpired:raise Stop("H2AT_AUTH_TIMEOUT_PARTIAL_STATE_UNKNOWN") from None
        need(code==0,"H2AT_AUTH_FAILED_OR_INTERACTIVE_REAUTH_REQUIRED")
    except OSError:raise Stop("H2AT_AUTH_START_UNKNOWN_NO_RETRY") from None
    finally:
        if p is not None and p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
            except BaseException:pass
def packet(raw):
    def unique(items):
        d={}
        for k,v in items:need(k not in d,"H2AT_UNTRUSTED_IPC");d[k]=v
        return d
    try:
        need(type(raw) is bytes and 0<len(raw)<=8192,"H2AT_UNTRUSTED_IPC")
        p=json.loads(raw,object_pairs_hook=unique)
        if type(p) is dict and set(p)=={"stop"} and p["stop"] in (
            "GUARD_DENIED","CACHE_OR_GUARD_VALIDATION_STOP","CACHE_MISSING","CACHE_SCHEMA_UNSUPPORTED",
            "CACHE_USER_METADATA_UNSUPPORTED","CACHE_OWNER_AMBIGUOUS","CACHE_EXPIRED_OR_INSUFFICIENT",
            "CACHE_WAL_OR_JOURNAL_UNSUPPORTED","CACHE_CHANGED_DURING_READ","SOURCE_CONTRACT_MISMATCH"):
            raise Stop("H2AT_READER_"+p["stop"])
        need(type(p) is dict and set(p)=={"protocol","token","checkedAt"} and p["protocol"]=="H2AT_TOKEN_V1","H2AT_UNTRUSTED_IPC")
        need(type(p["token"]) is str and re.fullmatch(r"[A-Za-z0-9._~+-]{40,4096}",p["token"]) is not None,"H2AT_UNTRUSTED_IPC")
        need(type(p["checkedAt"]) in (int,float) and 0<=time.time()-p["checkedAt"]<=10,"H2AT_IPC_FRESHNESS_STOP")
        return p
    except Stop:raise
    except BaseException:raise Stop("H2AT_UNTRUSTED_IPC") from None
def reader_child(fd,attempt):
    base,reader,ar,helper,_aq,_ap=libraries()
    need(os.geteuid()==0 and type(fd) is int and fd>2 and re.fullmatch(r"[a-f0-9]{32}",attempt or "") is not None)
    need(stat.S_ISFIFO(os.fstat(fd).st_mode) and os.readlink("/proc/self/fd/"+str(fd)).startswith("pipe:["))
    parent=json.loads(ar.private_read(AUTH_MARKER))
    need(parent.get("scope")==AUTH_SCOPE and parent.get("attempt")==attempt and
         parent.get("sourceSha256")==sha(Path(__file__).read_bytes()) and
         parent.get("approvals")==["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"])
    status=json.loads(ar.private_read(EVIDENCE/"auth-result.json"))
    need(status=={"scope":AUTH_SCOPE,"attempt":attempt,"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"})
    config_scope(reader,ar,helper);sdk_contract(reader,helper)
    ar.write_new(CHILD_MARKER,{"scope":AUTH_SCOPE,"attempt":attempt,"phase":"GUARDED_CACHE_READ_ONCE"})
    sent=False
    def publish(value):
        nonlocal sent
        if not sent:sent=True;os.write(fd,json.dumps(value,separators=(",",":")).encode())
    observation=ar.Observation(lambda _ignored:publish({"stop":"GUARD_DENIED"}))
    try:
        ar.install_observer(helper,observation) # Frozen no-socket/no-write/immutable-SQLite policy UNCHANGED.
        checked=time.time()
        token=reader.validated_user_token(helper.CONFIG,helper.OWNER,datetime.datetime.fromtimestamp(checked,datetime.timezone.utc))
        reader.source_contract(helper)
        publish({"protocol":"H2AT_TOKEN_V1","token":token,"checkedAt":checked})
        token=None;return 0
    except reader.Stop as error:
        publish({"stop":error.code if error.code in reader.CODES else "CACHE_OR_GUARD_VALIDATION_STOP"});return 2
    except BaseException:publish({"stop":"CACHE_OR_GUARD_VALIDATION_STOP"});return 2
def read_token(attempt):
    rd,wr=os.pipe();p=None;raw=b""
    try:
        system=native(Path(sys.executable))
        p=subprocess.Popen([str(system),"-I","-B",str(Path(__file__).resolve()),"--h2at-internal-reader",
            "--result-fd",str(wr),"--attempt-id",attempt],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,pass_fds=(wr,),env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
        os.close(wr);wr=None
        deadline=time.monotonic()+12
        if select.select([rd],[],[],12)[0]:
            # Drain bounded anonymous pipe, do not accept a truncated prefix.
            while len(raw)<=8192:
                remaining=deadline-time.monotonic()
                need(remaining>0 and select.select([rd],[],[],remaining)[0],"H2AT_READER_TIMEOUT_OR_EMPTY_STOP")
                part=os.read(rd,8193-len(raw))
                if not part:break
                raw+=part
        need(raw,"H2AT_READER_TIMEOUT_OR_EMPTY_STOP")
        value=packet(raw)
        need(p.wait(timeout=2)==0,"H2AT_READER_EXIT_NOT_SUCCESS")
        return value
    except Stop:raise
    except BaseException:raise Stop("H2AT_READER_UNKNOWN_STOP") from None
    finally:
        raw=None
        if p is not None:
            try:
                if p.poll() is None:p.kill()
                p.wait(timeout=2)
            except BaseException:pass
        os.close(rd)
        if wr is not None:os.close(wr)
def prepare(ap,base):
    bundle=ap.prepare_bundle(EVIDENCE) # All exact sources preloaded; verify_sources forbids fallback download.
    target=bundle/RUNTIME_PATH
    ap.write_new(target,(base/RUNTIME_PATH).read_bytes())
    sys.path.insert(0,str(bundle/"scripts"))
    rt=load(target,"h2at_runtime_library")
    need(rt.SCOPE=="oldx.h2at.corrected-child-config-selective.v1" and rt.AM_SUMMARY_SHA==
        "99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f","H2AT_RUNTIME_PIN_DRIFT")
    return bundle,rt,sys.modules["step05_h2ao_oci_identity"]
def bundle_check(ap,bundle):
    ap.verify_bundle(bundle)
    need(blob(ap.private_read(bundle/RUNTIME_PATH,100000))==RUNTIME_BLOB,"H2AT_RUNTIME_SOURCE_DRIFT")
def invoke_new_runtime(ap,bundle,proofs,evidence):
    bundle_check(ap,bundle)
    command=[sys.executable,"-B",str(bundle/RUNTIME_PATH),"--manifest-directory",str(proofs),
             "--execute-h2ao-once","--owner-approved-selective-off-only"]
    env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}
    log=evidence/"private-h2at-runtime-output.log";p=None;timed=False
    with open(log,"xb") as out:
        os.chmod(log,0o600)
        try:
            p=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=out,stderr=out,env=env)
            deadline=time.monotonic()+4200
            while p.poll() is None:
                if time.monotonic()>deadline or log.stat().st_size>65536:
                    timed=True;p.kill();break
                time.sleep(0.1)
            p.wait(timeout=5)
        except (OSError,subprocess.TimeoutExpired):raise Stop("H2AT_RUNTIME_CHILD_STATE_UNKNOWN_NO_RETRY") from None
        finally:out.flush();os.fsync(out.fileno())
    result={"status":"STOP" if timed or p.returncode else "RETURNED","exitCode":p.returncode,"timedOutOrOutputLimit":timed,
            "outputSha256":sha(ap.private_read(log,131072)),"outcome":"UNKNOWN"}
    ap.receipt(evidence/"private-h2at-runtime-child-result.json",result)
    if timed or p.returncode:return result
    text=ap.private_read(log,65536).decode("utf8","replace")
    paths=re.findall(r"^H2AT_RUNTIME_PRIVATE_EVIDENCE=(/root/oldx-h2at-runtime-selective-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8})$",text,re.M)
    hashes=re.findall(r"^H2AT_RUNTIME_SUMMARY_SHA256=([a-f0-9]{64})$",text,re.M)
    need(len(paths)==len(hashes)==1,"H2AT_RUNTIME_SUMMARY_LOCATION_NOT_VERIFIED")
    raw=ap.private_read(Path(paths[0])/"summary.json")
    need(sha(raw)==hashes[0],"H2AT_RUNTIME_SUMMARY_SHA_MISMATCH")
    summary=json.loads(raw)
    need(summary.get("scope")=="oldx.h2at.corrected-child-config-selective.v1" and
         summary.get("outcome")=="COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED" and
         set(summary.get("roles",{}))==set(ap.PINS) and
         all(v.get("runtime")=="COMPLETE" and v.get("scan")=="COMPLETE" for v in summary["roles"].values()),
         "H2AT_RUNTIME_COMPLETE_ROLE_EVIDENCE_MISSING")
    return {**result,"status":"COMPLETE_OFF_EVIDENCE","outcome":summary["outcome"],"summarySha256":hashes[0]}
def proof_workflow(ap,aq,identity,historic,packet_value):
    # Use immutable reviewed acquisition loop; only the additive class's global scope changes.
    aq.SCOPE=SCOPE
    class Proofs(aq.proof_class(ap)):
        def handoff(self,bundle,approved,call):
            bundle_check(ap,bundle)
            return ap.Workflow.handoff(self,bundle,approved,call)
    started=time.monotonic();checked_at=packet_value["checkedAt"]
    def fetch(role,token):
        need(time.monotonic()-started<=120 and 0<=time.time()-checked_at<=130,"H2AT_TOKEN_WINDOW_ELAPSED")
        return ap.get_manifest(role,token)
    return Proofs(EVIDENCE,PROOF_MARKER,identity,historic,fetch=fetch)
def execute():
    need(platform.system()=="Linux" and "microsoft" in platform.release().lower() and os.geteuid()==0,"H2AT_OWNER_ROOT_WSL_REQUIRED")
    os.umask(0o077);unused()
    base,reader,ar,helper,aq,ap=libraries()
    config=config_scope(reader,ar,helper);python=sdk_contract(reader,helper)
    snapshots=history(reader,ar,aq);snapshots.update(config)
    EVIDENCE.mkdir(mode=0o700);state={"scope":SCOPE,"phase":"PREFLIGHT","outcome":"STOP_NO_AUTOMATIC_RETRY",
        "security":"HOLD","production":"OFF_NO_GO","roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
    token_data=None;workflow=None
    try:
        bundle,rt,identity=prepare(ap,base)
        _raw,historic,old=rt.history();snapshots.update(old);snapshots.update(aq.prior_ap(ap))
        rt.owner_scope();rt.old.proposal_check(ap.private_read(bundle/"deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json"))
        need(rt.REFS==ap.REFS,"H2AT_IMAGE_PINS_CHANGED")
        rt.private_dir(rt.DB);need(shutil.disk_usage(ROOT).free>=4*1024**3,"H2AT_LOCAL_DISK_BELOW_4_GIB")
        need(shutil.which("docker") is not None,"H2AT_DOCKER_MISSING")
        native(Path(shutil.which("docker")));native(rt.GRYPE)
        verify_sources(base);bundle_check(ap,bundle);unchanged(ar,snapshots)
        preauth_user_metadata(reader,helper)
        attempt=secrets.token_hex(16)
        ar.write_new(AUTH_MARKER,{"scope":AUTH_SCOPE,"attempt":attempt,"sourceSha256":sha(Path(__file__).read_bytes()),
            "approvals":["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"]})
        state["phase"]="AUTH_ATTEMPTED";ap.receipt(EVIDENCE/"summary.json",state)
        supported_auth(helper,python) # Explicit future auth network/cache writes; NEVER under or weakening reader guard.
        ar.write_new(EVIDENCE/"auth-result.json",{"scope":AUTH_SCOPE,"attempt":attempt,"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"})
        unchanged(ar,snapshots);sdk_contract(reader,helper);verify_sources(base)
        state["phase"]="GUARDED_READER";ap.receipt(EVIDENCE/"summary.json",state)
        token_data=read_token(attempt)
        unchanged(ar,snapshots);verify_sources(base);bundle_check(ap,bundle)
        workflow=proof_workflow(ap,aq,identity,_raw,token_data)
        try:workflow.acquire(token_data["token"])
        finally:token_data=None
        workflow.verify_proofs();unchanged(ar,snapshots);bundle_check(ap,bundle)
        workflow.handoff(bundle,True,lambda b,p,e:invoke_new_runtime(ap,b,p,e))
        state=workflow.summary;return 0
    except BaseException as error:
        state=workflow.summary if workflow else state
        # Never serialize exceptions/SDK arguments/private token packet.
        code=getattr(error,"code","H2AT_UNKNOWN_STOP")
        if type(code) is not str or re.fullmatch(r"[A-Z0-9_]{1,100}",code) is None:code="H2AT_UNKNOWN_STOP"
        state.update(outcome="STOP_NO_AUTOMATIC_RETRY",failureCode=code)
        ap.receipt(EVIDENCE/"summary.json",state);return 2
    finally:
        token_data=None
        print("H2AT_SUMMARY_SHA256="+sha(ap.private_read(EVIDENCE/"summary.json")))
        print("H2AT_PRODUCTION=OFF_NO_GO")
class Parser(argparse.ArgumentParser):
    def error(self,message):raise Stop("H2AT_ARGUMENT_STOP")
def cli(argv=None):
    p=Parser(add_help=False)
    p.add_argument("--owner-approved-h2at-user-auth-cache-write-once",action="store_true")
    p.add_argument("--owner-approved-h2at-four-pinned-gets-once",action="store_true")
    p.add_argument("--owner-approved-h2at-conditional-off-runtime-once",action="store_true")
    p.add_argument("--h2at-internal-reader",action="store_true")
    p.add_argument("--result-fd",type=int);p.add_argument("--attempt-id")
    a=p.parse_args(argv)
    if a.h2at_internal_reader:
        try:return reader_child(a.result_fd,a.attempt_id)
        except BaseException:return 2
    if not(a.owner_approved_h2at_user_auth_cache_write_once and a.owner_approved_h2at_four_pinned_gets_once and a.owner_approved_h2at_conditional_off_runtime_once):
        print("H2AT=OFF_THREE_NEW_ACTION_SPECIFIC_APPROVALS_REQUIRED");return 0
    need(a.result_fd is None and a.attempt_id is None)
    return execute()
if __name__=="__main__":
    try:result=cli()
    except BaseException:print("H2AT=STOP_NO_RETRY");result=2
    sys.exit(result)
