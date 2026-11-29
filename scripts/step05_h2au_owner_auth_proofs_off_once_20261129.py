#!/usr/bin/env python3
"""H2AU recovery: three NEW approvals, supported SDK auth, guarded reader, four proofs, OFF runtime."""
from __future__ import annotations
import argparse,configparser,datetime,hashlib,importlib.util,json,os,platform,re,select,secrets,shutil,signal,stat,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path("/root")
SCOPE="oldx.h2au.four-proofs.corrected-runtime.v1"
AUTH_SCOPE="oldx.h2au.supported-user-auth-and-guarded-reader.v1"
AUTH_MARKER=ROOT/".oldx-step05-h2au-supported-owner-auth-once-20261129"
CHILD_MARKER=ROOT/".oldx-step05-h2au-sdk-free-reader-once-20261129"
PROOF_MARKER=ROOT/".oldx-step05-h2au-four-child-proofs-once-20261129"
EVIDENCE=ROOT/"oldx-h2au-recovery-20261129"
PREFLIGHT_MARKER=ROOT/".oldx-step05-h2au-source-preflight-once-20261129"
AT_EVIDENCE=ROOT/"oldx-h2at-recovery-20261129"
AT_SUMMARY_SHA="d168c8d6637a6abffa03eab3be7a482391fb59c420dd0613f969b84af0f45347"
AT_NAMES=(
 ".oldx-step05-h2at-supported-owner-auth-once-20261129",
 ".oldx-step05-h2at-sdk-free-reader-once-20261129",
 ".oldx-step05-h2at-four-child-proofs-once-20261129",
 ".oldx-step05-h2at-runtime-selective-continuation-once-20261129",
 ".oldx-step05-h2at-runtime-local-readonly-preflight-once-20261129",
 ".oldx-step05-h2at-runtime-one-mediator-manifest-get-once-20261129",
 ".oldx-step05-h2at-runtime-image-evidence-20261129")
AS_RECEIPT_SHA="95dff1c8844ad758d8bc4b085f8ea91e6d7e1477ea447b2cfc45055eafaeeb56"
RUNTIME_PATH="scripts/step05_h2au_recovery_runtime_once_20261129.py"
RUNTIME_BLOB="baee01ad40a25fbb6fad48a97a90aeed8a8d0504"
BLOBS={
 "scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py":"3a3673063ab54f14311eccf2d17fc7e69ba0733f",
 "scripts/step05_h2at_recovery_runtime_once_20261129.py":"80c0544ce4a2ef835fea6f82b63ff654ed3c45be",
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
    def __init__(self,code="H2AU_PREFLIGHT_STOP"):self.code=code;super().__init__(code)
def need(ok,code="H2AU_PREFLIGHT_STOP"):
    if not ok:raise Stop(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def verify_sources(base):
    for name,expected in BLOBS.items():
        p=base/name;need(not p.is_symlink() and blob(p.read_bytes())==expected,"H2AU_SOURCE_DRIFT")
def libraries():
    base=Path(__file__).resolve().parents[1];verify_sources(base)
    reader=load(base/"scripts/step05_h2as_sdk_free_user_cache_assessment_once_20261129.py","h2au_reader_library")
    ar,helper=reader.dependencies()
    aq=load(base/"scripts/step05_h2aq_four_proofs_corrected_runtime_once_20261129.py","h2au_aq_library")
    ap=aq.engine() # immutable library only; NO old entrypoint or token helper execution
    return base,reader,ar,helper,aq,ap
def unused():
    runtime=[ROOT/name for name in (
        '.oldx-step05-h2au-runtime-selective-continuation-once-20261129',
        '.oldx-step05-h2au-runtime-local-readonly-preflight-once-20261129',
        '.oldx-step05-h2au-runtime-one-mediator-manifest-get-once-20261129',
        '.oldx-step05-h2au-runtime-image-evidence-20261129')]
    for p in (PREFLIGHT_MARKER,AUTH_MARKER,CHILD_MARKER,PROOF_MARKER,EVIDENCE,*runtime):
        need(not p.exists() and not p.is_symlink(),"H2AU_ATTEMPT_ALREADY_CONSUMED")
def history(reader,ar,aq):
    reader.prior(ar);ar.prior_state() # exact original no-role AQ stop + old AP/AO/AQ barriers
    raw=ar.private_read(reader.EVIDENCE/"receipt.json")
    need(sha(raw)==AS_RECEIPT_SHA,"H2AU_AS_RECEIPT_DRIFT")
    value=json.loads(raw)
    need(value=={**reader.packet("CACHE_EXPIRED_OR_INSUFFICIENT"),"scope":reader.SCOPE,
        "sourceSha256":value.get("sourceSha256"),"sdkSourceHashes":value.get("sdkSourceHashes"),
        "helperBlob":reader.HELPER_BLOB,"guardBlob":reader.GUARD_BLOB,"priorReceiptSha256":reader.AR_RECEIPT_SHA},
        "H2AU_AS_RESULT_DRIFT")
    need(value["sourceSha256"]==sha(Path(reader.__file__).read_bytes()) and value["sdkSourceHashes"]==
        {"store":reader.SDK_SOURCE["lib/googlecloudsdk/core/credentials/store.py"],
         "creds":reader.SDK_SOURCE["lib/googlecloudsdk/core/credentials/creds.py"]},"H2AU_AS_SOURCE_DRIFT")
    parent=json.loads(ar.private_read(reader.MARKER));child=json.loads(ar.private_read(reader.CHILD_MARKER))
    need(parent.get("scope")==child.get("scope")==reader.SCOPE and parent.get("attempt")==child.get("attempt") and
         re.fullmatch(r"[a-f0-9]{32}",parent.get("attempt","")) is not None and
         parent.get("sourceSha256")==value["sourceSha256"] and parent.get("helperBlob")==reader.HELPER_BLOB and
         parent.get("guardBlob")==reader.GUARD_BLOB,"H2AU_AS_CONSUMED_MARKERS_DRIFT")
    # Snapshot raw bytes, not tokens/credential stores.
    paths=(reader.EVIDENCE/"receipt.json",reader.MARKER,reader.CHILD_MARKER,
           ar.EVIDENCE/"receipt.json",ar.MARKER,ar.CHILD_MARKER,ar.PRIOR/"summary.json")
    return {str(p):sha(ar.private_read(p)) for p in paths}
def config_scope(reader,ar,helper):
    reader.owner_scope(ar,helper)
    cfg=configparser.ConfigParser(interpolation=None)
    cfg.read_string(ar.private_read(helper.CONFIG/"configurations/config_default",16384).decode())
    need(not cfg.defaults(),"H2AU_CONFIG_OVERRIDES_UNSUPPORTED")
    # Do not guess safety of proxy, endpoint, certificate, auth or logging overrides.
    allowed={"core":{"account","project","universe_domain","disable_usage_reporting"},
             "auth":{"impersonate_service_account","credential_file_override","access_token_file","token_host","client_id","client_secret"}}
    for section in cfg.sections():
        need(section in allowed and set(cfg[section])<=allowed[section],"H2AU_CONFIG_OVERRIDES_UNSUPPORTED")
    return {str(helper.CONFIG/"active_config"):sha(ar.private_read(helper.CONFIG/"active_config",200)),
            str(helper.CONFIG/"configurations/config_default"):sha(ar.private_read(helper.CONFIG/"configurations/config_default",16384))}
def unchanged(ar,snapshots,limits):
    # Historical report has its OWN frozen64MiB contract; do not apply AR's8KiB default.
    for p,expected in snapshots.items():
        need(p in limits,"H2AU_UNDECLARED_SNAPSHOT_PATH")
        raw=ar.private_read(Path(p),limits[p])
        need(sha(raw)==expected,"H2AU_PROTECTED_EVIDENCE_OR_CONFIG_CHANGED")
def snapshot_limits(reader,ar,helper,aq,rt):
    paths={
        reader.EVIDENCE/"receipt.json":8192,reader.MARKER:8192,reader.CHILD_MARKER:8192,
        ar.EVIDENCE/"receipt.json":8192,ar.MARKER:8192,ar.CHILD_MARKER:8192,ar.PRIOR/"summary.json":8192,
        helper.CONFIG/"active_config":200,helper.CONFIG/"configurations/config_default":16384,
        rt.old.H2AJ:32768,rt.old.H2AK:32768,rt.AN_MARKER:32768,rt.old.MARKER:8192,
        rt.AM_EVIDENCE/"summary.json":8192,rt.old.HISTORIC:64*1024*1024,
        rt.AM_GLOBAL/(rt.PINS["mediator"][1]+"-scan.json"):8192,
        aq.OLD_AP_EVIDENCE/"summary.json":4096,AT_EVIDENCE/"summary.json":8192}
    return {str(path):limit for path,limit in paths.items()}
def prior_at(ar):
    raw=ar.private_read(AT_EVIDENCE/"summary.json",8192)
    need(sha(raw)==AT_SUMMARY_SHA,"H2AU_PRIOR_AT_SUMMARY_SHA_DRIFT")
    value=json.loads(raw)
    expected={"scope":"oldx.h2at.four-proofs.corrected-runtime.v1","phase":"PREFLIGHT",
        "outcome":"STOP_NO_AUTOMATIC_RETRY","failureCode":"H2AT_UNKNOWN_STOP","security":"HOLD",
        "production":"OFF_NO_GO","roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
    need(value==expected,"H2AU_PRIOR_AT_NOT_EXACT_PREAUTH_STOP")
    for name in AT_NAMES:
        path=ROOT/name;need(not path.exists() and not path.is_symlink(),"H2AU_PRIOR_AT_ATTEMPT_NO_REPLAY")
    for role in ("mediator","gateway","backend","reader"):
        for p in (AT_EVIDENCE/"proofs"/(role+"-child-manifest.json"),AT_EVIDENCE/(role+"-receipt.json")):
            need(not p.exists() and not p.is_symlink(),"H2AU_PRIOR_AT_ROLE_ATTEMPT_FOUND")
    need(not (AT_EVIDENCE/"auth-result.json").exists() and not (AT_EVIDENCE/"auth-result.json").is_symlink(),"H2AU_PRIOR_AT_AUTH_ATTEMPT_FOUND")
    return {str(AT_EVIDENCE/"summary.json"):sha(raw)}
STAGES=frozenset(("FROZEN_DEPENDENCY_IMPORT","OWNER_SDK_CONTRACT","PRIOR_ATTEMPT_HISTORY","BUNDLE_AND_IMPORT",
    "RUNTIME_HISTORY","PRIOR_AP_HISTORY","APPROVED_IMAGE_OWNER_SCOPE","LOCAL_REQUIREMENTS",
    "FROZEN_SOURCE_RECHECK","BUNDLE_RECHECK","PROTECTED_EVIDENCE_RECHECK","USER_METADATA"))
KINDS=frozenset(("FILE_MISSING","PERMISSION_DENIED","MODULE_MISSING","IMPORT_FAILED","SOURCE_SYNTAX",
    "KEY_MISSING","ATTRIBUTE_MISSING","TYPE_MISMATCH","JSON_INVALID","VALUE_INVALID","OS_ERROR","POLICY_DENIED","UNCLASSIFIED"))
def exception_kind(error):
    # Hard-coded enum only. NEVER messages/tracebacks/args/paths/arbitrary class names or .code.
    if isinstance(error,FileNotFoundError):return "FILE_MISSING"
    if isinstance(error,PermissionError):return "PERMISSION_DENIED"
    if isinstance(error,ModuleNotFoundError):return "MODULE_MISSING"
    if isinstance(error,ImportError):return "IMPORT_FAILED"
    if isinstance(error,SyntaxError):return "SOURCE_SYNTAX"
    if isinstance(error,KeyError):return "KEY_MISSING"
    if isinstance(error,AttributeError):return "ATTRIBUTE_MISSING"
    if isinstance(error,TypeError):return "TYPE_MISMATCH"
    if isinstance(error,json.JSONDecodeError):return "JSON_INVALID"
    if isinstance(error,ValueError):return "VALUE_INVALID"
    if isinstance(error,OSError):return "OS_ERROR"
    if isinstance(error,Stop) or type(error).__name__=="Stop":return "POLICY_DENIED"
    return "UNCLASSIFIED"
class PreflightFailure(Stop):
    def __init__(self,stage,kind):
        super().__init__("H2AU_PREFLIGHT_STAGE_FAILURE");self.stage=stage;self.kind=kind
def step(stage,call):
    need(stage in STAGES,"H2AU_INVALID_PREFLIGHT_STAGE")
    try:return call()
    except PreflightFailure:raise
    except BaseException as error:raise PreflightFailure(stage,exception_kind(error)) from None
def local_requirements(rt):
    rt.private_dir(rt.DB);need(shutil.disk_usage(ROOT).free>=4*1024**3,"H2AU_LOCAL_DISK_BELOW_4_GIB")
    docker=shutil.which("docker");need(docker is not None,"H2AU_DOCKER_MISSING")
    native(Path(docker));native(rt.GRYPE)
def run_preflight(base,reader,ar,helper,aq,ap,snapshots,prepared):
    bundle,rt,identity=prepared
    raw,historic,old=step("RUNTIME_HISTORY",rt.history);snapshots.update(old)
    snapshots.update(step("PRIOR_AP_HISTORY",lambda:aq.prior_ap(ap)))
    def image_scope():
        rt.owner_scope()
        rt.old.proposal_check(ap.private_read(bundle/"deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json"))
        need(rt.REFS==ap.REFS,"H2AU_IMAGE_PINS_CHANGED")
    step("APPROVED_IMAGE_OWNER_SCOPE",image_scope)
    step("LOCAL_REQUIREMENTS",lambda:local_requirements(rt))
    step("FROZEN_SOURCE_RECHECK",lambda:verify_sources(base));step("BUNDLE_RECHECK",lambda:bundle_check(ap,bundle))
    limits=snapshot_limits(reader,ar,helper,aq,rt)
    step("PROTECTED_EVIDENCE_RECHECK",lambda:unchanged(ar,snapshots,limits))
    step("USER_METADATA",lambda:preauth_user_metadata(reader,helper))
    return bundle,rt,identity,raw,historic,snapshots,limits
def exclusive_status(path,value):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(value,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
    directory=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)
def save_summary(state):
    p=EVIDENCE/"summary.json";tmp=EVIDENCE/(".summary-"+secrets.token_hex(8))
    exclusive_status(tmp,state);os.replace(tmp,p)
    fd=os.open(EVIDENCE,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def native(path):
    path=path.resolve(strict=True);s=path.stat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and os.access(path,os.X_OK),"H2AU_NATIVE_TOOL_UNTRUSTED")
    with path.open("rb") as f:need(f.read(4)==b"\x7fELF","H2AU_NATIVE_ELF_REQUIRED")
    return path
def sdk_contract(reader,helper):
    reader.source_contract(helper)
    for rel,expected in SDK_EXTRA.items():
        p=helper.SDK/rel
        need(not p.is_symlink() and sha(p.read_bytes())==expected,"H2AU_SDK_SOURCE_DRIFT")
    python=native(helper.SDK/"platform/bundledpythonunix/bin/python3")
    need(python.is_relative_to(helper.SDK.resolve(strict=True)),"H2AU_SDK_PYTHON_OUTSIDE_ISOLATED_SDK")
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
    need(reader.metadata(path)==before,"H2AU_USER_METADATA_CHANGED_BEFORE_AUTH")
def supported_auth(helper,python):
    command,env=auth_spec(helper,python)
    p=None
    try:
        p=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            env=env,shell=False,start_new_session=True)
        try:code=p.wait(timeout=90)
        except subprocess.TimeoutExpired:raise Stop("H2AU_AUTH_TIMEOUT_PARTIAL_STATE_UNKNOWN") from None
        need(code==0,"H2AU_AUTH_FAILED_OR_INTERACTIVE_REAUTH_REQUIRED")
    except OSError:raise Stop("H2AU_AUTH_START_UNKNOWN_NO_RETRY") from None
    finally:
        if p is not None and p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
            except BaseException:pass
def packet(raw):
    def unique(items):
        d={}
        for k,v in items:need(k not in d,"H2AU_UNTRUSTED_IPC");d[k]=v
        return d
    try:
        need(type(raw) is bytes and 0<len(raw)<=8192,"H2AU_UNTRUSTED_IPC")
        p=json.loads(raw,object_pairs_hook=unique)
        if type(p) is dict and set(p)=={"stop"} and p["stop"] in (
            "GUARD_DENIED","CACHE_OR_GUARD_VALIDATION_STOP","CACHE_MISSING","CACHE_SCHEMA_UNSUPPORTED",
            "CACHE_USER_METADATA_UNSUPPORTED","CACHE_OWNER_AMBIGUOUS","CACHE_EXPIRED_OR_INSUFFICIENT",
            "CACHE_WAL_OR_JOURNAL_UNSUPPORTED","CACHE_CHANGED_DURING_READ","SOURCE_CONTRACT_MISMATCH"):
            raise Stop("H2AU_READER_"+p["stop"])
        need(type(p) is dict and set(p)=={"protocol","token","checkedAt"} and p["protocol"]=="H2AU_TOKEN_V1","H2AU_UNTRUSTED_IPC")
        need(type(p["token"]) is str and re.fullmatch(r"[A-Za-z0-9._~+-]{40,4096}",p["token"]) is not None,"H2AU_UNTRUSTED_IPC")
        need(type(p["checkedAt"]) in (int,float) and 0<=time.time()-p["checkedAt"]<=10,"H2AU_IPC_FRESHNESS_STOP")
        return p
    except Stop:raise
    except BaseException:raise Stop("H2AU_UNTRUSTED_IPC") from None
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
        publish({"protocol":"H2AU_TOKEN_V1","token":token,"checkedAt":checked})
        token=None;return 0
    except reader.Stop as error:
        publish({"stop":error.code if error.code in reader.CODES else "CACHE_OR_GUARD_VALIDATION_STOP"});return 2
    except BaseException:publish({"stop":"CACHE_OR_GUARD_VALIDATION_STOP"});return 2
def read_token(attempt):
    rd,wr=os.pipe();p=None;raw=b""
    try:
        system=native(Path(sys.executable))
        p=subprocess.Popen([str(system),"-I","-B",str(Path(__file__).resolve()),"--h2au-internal-reader",
            "--result-fd",str(wr),"--attempt-id",attempt],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,pass_fds=(wr,),env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
        os.close(wr);wr=None
        deadline=time.monotonic()+12
        if select.select([rd],[],[],12)[0]:
            # Drain bounded anonymous pipe, do not accept a truncated prefix.
            while len(raw)<=8192:
                remaining=deadline-time.monotonic()
                need(remaining>0 and select.select([rd],[],[],remaining)[0],"H2AU_READER_TIMEOUT_OR_EMPTY_STOP")
                part=os.read(rd,8193-len(raw))
                if not part:break
                raw+=part
        need(raw,"H2AU_READER_TIMEOUT_OR_EMPTY_STOP")
        value=packet(raw)
        need(p.wait(timeout=2)==0,"H2AU_READER_EXIT_NOT_SUCCESS")
        return value
    except Stop:raise
    except BaseException:raise Stop("H2AU_READER_UNKNOWN_STOP") from None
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
    rt=load(target,"h2au_runtime_library")
    need(rt.SCOPE=="oldx.h2au.corrected-child-config-selective.v1" and rt.AM_SUMMARY_SHA==
        "99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f","H2AU_RUNTIME_PIN_DRIFT")
    return bundle,rt,sys.modules["step05_h2ao_oci_identity"]
def bundle_check(ap,bundle):
    ap.verify_bundle(bundle)
    need(blob(ap.private_read(bundle/RUNTIME_PATH,100000))==RUNTIME_BLOB,"H2AU_RUNTIME_SOURCE_DRIFT")
def invoke_new_runtime(ap,bundle,proofs,evidence):
    bundle_check(ap,bundle)
    command=[sys.executable,"-B",str(bundle/RUNTIME_PATH),"--manifest-directory",str(proofs),
             "--execute-h2ao-once","--owner-approved-selective-off-only"]
    env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}
    log=evidence/"private-h2au-runtime-output.log";p=None;timed=False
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
        except (OSError,subprocess.TimeoutExpired):raise Stop("H2AU_RUNTIME_CHILD_STATE_UNKNOWN_NO_RETRY") from None
        finally:out.flush();os.fsync(out.fileno())
    result={"status":"STOP" if timed or p.returncode else "RETURNED","exitCode":p.returncode,"timedOutOrOutputLimit":timed,
            "outputSha256":sha(ap.private_read(log,131072)),"outcome":"UNKNOWN"}
    ap.receipt(evidence/"private-h2au-runtime-child-result.json",result)
    if timed or p.returncode:return result
    text=ap.private_read(log,65536).decode("utf8","replace")
    paths=re.findall(r"^H2AU_RUNTIME_PRIVATE_EVIDENCE=(/root/oldx-h2au-runtime-selective-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8})$",text,re.M)
    hashes=re.findall(r"^H2AU_RUNTIME_SUMMARY_SHA256=([a-f0-9]{64})$",text,re.M)
    need(len(paths)==len(hashes)==1,"H2AU_RUNTIME_SUMMARY_LOCATION_NOT_VERIFIED")
    raw=ap.private_read(Path(paths[0])/"summary.json")
    need(sha(raw)==hashes[0],"H2AU_RUNTIME_SUMMARY_SHA_MISMATCH")
    summary=json.loads(raw)
    need(summary.get("scope")=="oldx.h2au.corrected-child-config-selective.v1" and
         summary.get("outcome")=="COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED" and
         set(summary.get("roles",{}))==set(ap.PINS) and
         all(v.get("runtime")=="COMPLETE" and v.get("scan")=="COMPLETE" for v in summary["roles"].values()),
         "H2AU_RUNTIME_COMPLETE_ROLE_EVIDENCE_MISSING")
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
        need(time.monotonic()-started<=120 and 0<=time.time()-checked_at<=130,"H2AU_TOKEN_WINDOW_ELAPSED")
        return ap.get_manifest(role,token)
    return Proofs(EVIDENCE,PROOF_MARKER,identity,historic,fetch=fetch)
def execute():
    need(platform.system()=="Linux" and "microsoft" in platform.release().lower() and os.geteuid()==0,"H2AU_OWNER_ROOT_WSL_REQUIRED")
    os.umask(0o077);unused()
    EVIDENCE.mkdir(mode=0o700)
    exclusive_status(PREFLIGHT_MARKER,{"scope":AUTH_SCOPE,"phase":"PREFLIGHT_CONSUMED","sourceSha256":sha(Path(__file__).read_bytes())})
    state={"scope":SCOPE,"phase":"PREFLIGHT","outcome":"STOP_NO_AUTOMATIC_RETRY",
        "security":"HOLD","production":"OFF_NO_GO","roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
    token_data=None;workflow=None;ap=None
    try:
        base,reader,ar,helper,aq,ap=step("FROZEN_DEPENDENCY_IMPORT",libraries)
        config=step("OWNER_SDK_CONTRACT",lambda:config_scope(reader,ar,helper))
        python=step("OWNER_SDK_CONTRACT",lambda:sdk_contract(reader,helper))
        def prior_history():
            value=history(reader,ar,aq);value.update(prior_at(ar));return value
        snapshots=step("PRIOR_ATTEMPT_HISTORY",prior_history);snapshots.update(config)
        prepared=step("BUNDLE_AND_IMPORT",lambda:prepare(ap,base))
        bundle,rt,identity,raw,historic,snapshots,limits=run_preflight(base,reader,ar,helper,aq,ap,snapshots,prepared)
        print("H2AU_PREFLIGHT=PASS_BEFORE_AUTH")
        # Fresh H2AU consent is mandatory even though old H2AT AUTH marker is absent.
        attempt=secrets.token_hex(16)
        ar.write_new(AUTH_MARKER,{"scope":AUTH_SCOPE,"attempt":attempt,"sourceSha256":sha(Path(__file__).read_bytes()),
            "approvals":["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"]})
        state["phase"]="AUTH_ATTEMPTED";save_summary(state)
        supported_auth(helper,python)
        ar.write_new(EVIDENCE/"auth-result.json",{"scope":AUTH_SCOPE,"attempt":attempt,"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"})
        unchanged(ar,snapshots,limits);prior_at(ar);sdk_contract(reader,helper);verify_sources(base)
        state["phase"]="GUARDED_READER";save_summary(state)
        token_data=read_token(attempt)
        unchanged(ar,snapshots,limits);prior_at(ar);verify_sources(base);bundle_check(ap,bundle)
        workflow=proof_workflow(ap,aq,identity,raw,token_data)
        try:workflow.acquire(token_data["token"])
        finally:token_data=None
        workflow.verify_proofs();unchanged(ar,snapshots,limits);prior_at(ar);bundle_check(ap,bundle)
        workflow.handoff(bundle,True,lambda b,p,e:invoke_new_runtime(ap,b,p,e))
        state=workflow.summary;return 0
    except BaseException as error:
        state=workflow.summary if workflow else state
        if isinstance(error,PreflightFailure):
            state.update(failureCode="H2AU_PREFLIGHT_STAGE_FAILURE",failureStage=error.stage,failureType=error.kind)
        else:
            code=getattr(error,"code","H2AU_UNKNOWN_STOP")
            if type(code) is not str or re.fullmatch(r"[A-Z0-9_]{1,100}",code) is None:code="H2AU_UNKNOWN_STOP"
            state.update(failureCode=code)
        state["outcome"]="STOP_NO_AUTOMATIC_RETRY";save_summary(state);return 2
    finally:
        token_data=None
        if state.get("failureStage") in STAGES and state.get("failureType") in KINDS:
            print("H2AU_PREFLIGHT_STAGE="+state["failureStage"])
            print("H2AU_PREFLIGHT_FAILURE_TYPE="+state["failureType"])
        print("H2AU_SUMMARY_SHA256="+sha((EVIDENCE/"summary.json").read_bytes()))
        print("H2AU_PRODUCTION=OFF_NO_GO")
class Parser(argparse.ArgumentParser):
    def error(self,message):raise Stop("H2AU_ARGUMENT_STOP")
def cli(argv=None):
    p=Parser(add_help=False)
    p.add_argument("--owner-approved-h2au-user-auth-cache-write-once",action="store_true")
    p.add_argument("--owner-approved-h2au-four-pinned-gets-once",action="store_true")
    p.add_argument("--owner-approved-h2au-conditional-off-runtime-once",action="store_true")
    p.add_argument("--h2au-internal-reader",action="store_true")
    p.add_argument("--result-fd",type=int);p.add_argument("--attempt-id")
    a=p.parse_args(argv)
    if a.h2au_internal_reader:
        try:return reader_child(a.result_fd,a.attempt_id)
        except BaseException:return 2
    if not(a.owner_approved_h2au_user_auth_cache_write_once and a.owner_approved_h2au_four_pinned_gets_once and a.owner_approved_h2au_conditional_off_runtime_once):
        print("H2AU=OFF_THREE_NEW_ACTION_SPECIFIC_APPROVALS_REQUIRED");return 0
    need(a.result_fd is None and a.attempt_id is None)
    return execute()
if __name__=="__main__":
    try:result=cli()
    except BaseException:print("H2AU=STOP_NO_RETRY");result=2
    sys.exit(result)
