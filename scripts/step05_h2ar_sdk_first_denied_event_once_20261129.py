#!/usr/bin/env python3
"""H2AR name-only SDK audit diagnostic. Default OFF; no proof/runtime continuation."""
from __future__ import annotations
import argparse,configparser,datetime,hashlib,importlib.util,json,logging,os,platform,re,select,stat,subprocess,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path("/root")
SCOPE="oldx.h2ar.sdk-first-denied-name.v1"
MARKER=ROOT/".oldx-step05-h2ar-sdk-audit-name-once-20261129"
CHILD_MARKER=ROOT/".oldx-step05-h2ar-sdk-audit-child-once-20261129"
EVIDENCE=ROOT/"oldx-h2ar-sdk-audit-name-20261129"
PRIOR=ROOT/"oldx-h2aq-proofs-20261128T203216Z-a05a4cc2"
PRIOR_SHA="838b3e8622d8dc4117ab8232733d7fe5601d0e60e3cec74bcb9ff8d34dc75590"
HELPER_BLOB="5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163"
CANARY="oldx.h2ar.guard_registration_check"
SAFE_EVENTS=frozenset((
 "open","sqlite3.connect","socket.__new__","socket.connect","socket.bind",
 "socket.getaddrinfo","socket.gethostbyname","socket.gethostbyaddr","socket.getnameinfo",
 "socket.sendto","socket.sendmsg","subprocess.Popen","os.exec","os.posix_spawn",
 "os.spawn","os.system","os.mkdir","os.remove","os.rmdir","os.rename","os.chmod",
 "os.chown","os.link","os.symlink","os.truncate"))
UNKNOWN="DENIED_EVENT_UNKNOWN"
NO_EVENT="NO_DENIED_EVENT"
RESULTS=frozenset(("DENIED","NO_DENIAL_CACHE_VALID","STOP_USER_REQUIRED","STOP_CACHE_MISSING",
 "STOP_EXPIRY_MISSING","STOP_CACHE_EXPIRED","STOP_SDK_UNKNOWN","STOP_GUARD_UNVERIFIED",
 "DIAGNOSTIC_TIMEOUT_UNKNOWN","UNTRUSTED_IPC_STOP","PREFLIGHT_STOP"))
OLD_NAMES=(
 ".oldx-step05-h2ap-four-child-manifests-and-h2ao-once-20261129",
 ".oldx-step05-h2ao-selective-continuation-once-20261129",
 ".oldx-step05-h2ao-local-readonly-preflight-once-20261129",
 ".oldx-step05-h2ao-one-mediator-manifest-get-once-20261129",
 ".oldx-step05-h2ao-image-evidence-20261129",
 ".oldx-step05-h2aq-four-child-proofs-once-20261129",
 ".oldx-step05-h2aq-runtime-selective-continuation-once-20261129",
 ".oldx-step05-h2aq-runtime-local-readonly-preflight-once-20261129",
 ".oldx-step05-h2aq-runtime-one-mediator-manifest-get-once-20261129",
 ".oldx-step05-h2aq-runtime-image-evidence-20261129")
class Stop(Exception):pass
def need(ok):
    if not ok:raise Stop()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def event_label(event):
    return event if type(event) is str and event in SAFE_EVENTS else UNKNOWN
def packet(result,event=NO_EVENT):
    need(type(result) is str and result in RESULTS)
    if result=="DENIED":event=event_label(event)
    else:need(event in (NO_EVENT,UNKNOWN))
    return {"protocol":"H2AR_V1","result":result,"firstDeniedEvent":event}
def decode(raw):
    def unique(items):
        value={}
        for k,v in items:
            if k in value:raise Stop()
            value[k]=v
        return value
    try:
        need(type(raw) is bytes and 0<len(raw)<=1024)
        value=json.loads(raw,object_pairs_hook=unique)
        need(type(value) is dict and set(value)=={"protocol","result","firstDeniedEvent"} and value["protocol"]=="H2AR_V1")
        normalized=packet(value["result"],value["firstDeniedEvent"])
        need(normalized==value)
        return normalized
    except BaseException:return packet("UNTRUSTED_IPC_STOP",UNKNOWN)
def private_read(path,limit=8192):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077)
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(limit+1)
        need(len(raw)<=limit);return raw
    finally:os.close(fd)
def write_new(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    d=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
def load_helper():
    p=Path(__file__).with_name("step05_h2ap_cached_owner_token.py")
    need(not p.is_symlink() and blob(p.read_bytes())==HELPER_BLOB)
    spec=importlib.util.spec_from_file_location("h2ar_frozen_guard",p)
    helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    return helper
def check_owner(helper):
    config=helper.CONFIG;s=config.stat()
    need(config.is_dir() and not config.is_symlink() and s.st_uid==0 and not s.st_mode&0o077)
    need(private_read(config/"active_config",200).decode().strip()=="default")
    parser=configparser.ConfigParser(interpolation=None)
    parser.read_string(private_read(config/"configurations/config_default",16384).decode())
    need(parser.get("core","account",fallback="")==helper.OWNER and parser.get("core","project",fallback="")=="oldx-staging")
    need(not parser.get("auth","impersonate_service_account",fallback="") and
         not parser.get("auth","credential_file_override",fallback="") and
         not parser.get("auth","access_token_file",fallback=""))
def prior_state():
    need(re.fullmatch(r"[a-f0-9]{64}",PRIOR_SHA) is not None)
    raw=private_read(PRIOR/"summary.json")
    need(sha(raw)==PRIOR_SHA)
    data=json.loads(raw)
    need(data.get("scope")=="oldx.h2aq.four-proofs.corrected-runtime.v1" and
         data.get("outcome")=="STOP_NO_AUTOMATIC_RETRY" and
         data.get("failureCode")=="OWNER_TOKEN_SDK_NETWORK_OR_MUTATION_FORBIDDEN" and
         data.get("roles")=={} and data.get("handoff")=={"status":"NOT_ATTEMPTED"})
    for role in ("mediator","gateway","backend","reader"):
        for path in (PRIOR/"proofs"/(role+"-child-manifest.json"),PRIOR/(role+"-receipt.json")):
            need(not path.exists() and not path.is_symlink())
    for name in OLD_NAMES:
        path=ROOT/name;need(not path.exists() and not path.is_symlink())
    return sha(raw)
class Observation:
    """Captures ONLY a safe event label; never stores args, exception or frames."""
    def __init__(self,publish):
        self.first=None;self.registered=False;self.publish=publish
    def wrap(self,original,denial_type):
        def hook(event,args):
            if self.first is not None:
                # Terminal latch: no SDK fallback/retry can pass a later audit event.
                raise denial_type("H2AR_TERMINAL_DENIAL")
            if type(event) is str and event==CANARY:self.registered=True
            try:original(event,args) # EXACT frozen policy still decides; no bypass.
            except denial_type:
                self.first=event_label(event)
                try:self.publish(packet("DENIED",self.first))
                except BaseException:pass # IPC failure cannot replace/permit the denial.
                raise # Propagate SAME original denial, without reading its contents.
            except BaseException:
                self.first=UNKNOWN
                try:self.publish(packet("DENIED",UNKNOWN))
                except BaseException:pass
                raise
        return hook
def install_observer(helper,observation):
    real_add=sys.addaudithook;count=0
    def register(original):
        nonlocal count
        count+=1;need(count==1)
        real_add(observation.wrap(original,helper.Stop))
    try:
        # Registration adapter, NOT disabling/removing an audit hook.
        sys.addaudithook=register
        helper.sandbox(helper.CONFIG) # Same immutable SQLite + denial policy.
    finally:sys.addaudithook=real_add
    need(count==1)
    sys.audit(CANARY) # Existing RuntimeError hooks may suppress new registration.
    need(observation.registered)
def cache_state(credential,is_user,now):
    try:
        if not is_user:return "STOP_USER_REQUIRED"
        token=credential.token;expiry=credential.expiry
        if type(token) is not str or not 40<=len(token)<=4096 or re.fullmatch(r"[A-Za-z0-9._~+-]+",token) is None:
            return "STOP_CACHE_MISSING"
        if not isinstance(expiry,datetime.datetime):return "STOP_EXPIRY_MISSING"
        if expiry.tzinfo is None:expiry=expiry.replace(tzinfo=datetime.timezone.utc)
        return "NO_DENIAL_CACHE_VALID" if 180<=(expiry-now).total_seconds()<=3700 else "STOP_CACHE_EXPIRED"
    except BaseException:return "STOP_SDK_UNKNOWN"
def sdk_probe(helper,observation):
    install_observer(helper,observation)
    from googlecloudsdk.core.credentials import store
    from google.oauth2.credentials import Credentials
    credential=store.Load(account=helper.OWNER,prevent_refresh=True,allow_account_impersonation=False)
    # No token packet: the diagnostic only classifies presence/expiry if no denial.
    result=cache_state(credential,isinstance(credential,Credentials),datetime.datetime.now(datetime.timezone.utc))
    credential=None
    return result
def child(fd,attempt):
    # No SDK until a fresh parent authorization and exclusive child claim exist.
    need(os.geteuid()==0 and type(fd) is int and fd>2 and re.fullmatch(r"[a-f0-9]{32}",attempt or "") is not None)
    need(stat.S_ISFIFO(os.fstat(fd).st_mode) and os.readlink("/proc/self/fd/"+str(fd)).startswith("pipe:["))
    parent=json.loads(private_read(MARKER))
    need(parent.get("scope")==SCOPE and parent.get("attempt")==attempt and
         parent.get("runnerSha256")==sha(Path(__file__).read_bytes()) and parent.get("helperBlob")==HELPER_BLOB)
    helper=load_helper();check_owner(helper)
    write_new(CHILD_MARKER,{"scope":SCOPE,"attempt":attempt,"phase":"ONE_SDK_DIAGNOSTIC_CHILD"})
    logging.disable(logging.CRITICAL);sys.dont_write_bytecode=True
    sys.path[:0]=[str(helper.SDK/"lib"),str(helper.SDK/"lib/third_party")]
    sent=False
    def publish(value):
        nonlocal sent
        if not sent:
            sent=True
            os.write(fd,json.dumps(value,separators=(",",":")).encode())
    observation=Observation(publish)
    try:
        result=sdk_probe(helper,observation)
        if observation.first is None:publish(packet(result))
    except BaseException:
        if observation.first is None:
            publish(packet("STOP_GUARD_UNVERIFIED" if not observation.registered else "STOP_SDK_UNKNOWN",UNKNOWN))
    return 0
def run_child(native,attempt,*,popen=subprocess.Popen,wait_ready=select.select):
    rd,wr=os.pipe();process=None;raw=b"";exit_code=None
    try:
        command=[str(native),"-I","-B",str(Path(__file__).resolve()),"--h2ar-internal-child",
            "--diagnostic-result-fd",str(wr),"--attempt-id",attempt]
        env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1",
            "CLOUDSDK_CONFIG":str(load_helper().CONFIG),"CLOUDSDK_CORE_CHECK_GCE_METADATA":"false",
            "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING":"1","CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK":"1"}
        process=popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            pass_fds=(wr,),env=env,shell=False)
        os.close(wr);wr=None
        ready=wait_ready([rd],[],[],15)[0]
        if ready:raw=os.read(rd,1025) # One <=PIPE_BUF JSON packet, no SDK stdout.
        value=decode(raw) if raw else packet("DIAGNOSTIC_TIMEOUT_UNKNOWN",UNKNOWN)
    except BaseException:value=packet("UNTRUSTED_IPC_STOP",UNKNOWN)
    finally:
        if process is not None:
            try:
                if process.poll() is None:process.kill() # ONLY own bounded diagnostic child.
                exit_code=process.wait(timeout=2)
            except BaseException:exit_code=None
        os.close(rd)
        if wr is not None:os.close(wr)
    return value,exit_code
def parent():
    need(platform.system()=="Linux" and "microsoft" in platform.release().lower() and os.geteuid()==0)
    os.umask(0o077)
    for p in (MARKER,CHILD_MARKER,EVIDENCE):need(not p.exists() and not p.is_symlink())
    helper=load_helper();check_owner(helper);prior_sha=prior_state()
    native=(helper.SDK/"platform/bundledpythonunix/bin/python3").resolve(strict=True)
    need(native.is_relative_to(helper.SDK.resolve(strict=True)) and native.stat().st_uid==0 and
         not native.stat().st_mode&0o022 and os.access(native,os.X_OK))
    with native.open("rb") as f:need(f.read(4)==b"\x7fELF")
    EVIDENCE.mkdir(mode=0o700)
    attempt=os.urandom(16).hex()
    write_new(MARKER,{"scope":SCOPE,"attempt":attempt,"phase":"OWNER_APPROVED_NAME_ONLY_DIAGNOSTIC",
        "runnerSha256":sha(Path(__file__).read_bytes()),"helperBlob":HELPER_BLOB})
    value,exit_code=run_child(native,attempt)
    # No private paths/args/output/credential data in marker or receipt.
    result={**value,"scope":SCOPE,"priorReceiptSha256":prior_sha,"runnerSha256":sha(Path(__file__).read_bytes()),
        "helperBlob":HELPER_BLOB,"childExitCode":exit_code,"security":"HOLD","production":"OFF_NO_GO"}
    write_new(EVIDENCE/"receipt.json",result)
    digest=sha(private_read(EVIDENCE/"receipt.json"))
    print("H2AR_RESULT="+value["result"])
    print("H2AR_FIRST_DENIED_EVENT="+value["firstDeniedEvent"])
    print("H2AR_RECEIPT_SHA256="+digest)
    print("H2AR_PRODUCTION=OFF_NO_GO")
    return 0 if value["result"]=="DENIED" else 2
class SafeParser(argparse.ArgumentParser):
    def error(self,message):raise Stop() # Never echo arguments or script/private paths.
def cli(argv=None):
    parser=SafeParser(prog="H2AR",description=__doc__,add_help=False)
    parser.add_argument("--owner-approved-h2ar-sdk-audit-name-once",action="store_true")
    parser.add_argument("--h2ar-internal-child",action="store_true")
    parser.add_argument("--diagnostic-result-fd",type=int)
    parser.add_argument("--attempt-id")
    args=parser.parse_args(argv)
    if args.h2ar_internal_child:
        try:return child(args.diagnostic_result_fd,args.attempt_id)
        except BaseException:return 2 # No traceback or SDK exception contents.
    if not args.owner_approved_h2ar_sdk_audit_name_once:
        print("H2AR=OFF_NEW_DIAGNOSTIC_OWNER_APPROVAL_REQUIRED");return 0
    need(args.diagnostic_result_fd is None and args.attempt_id is None)
    return parent()
if __name__=="__main__":
    try:exit_code=cli()
    except BaseException:
        print("H2AR_RESULT=PREFLIGHT_STOP")
        print("H2AR_FIRST_DENIED_EVENT=DENIED_EVENT_UNKNOWN")
        exit_code=2
    sys.exit(exit_code)
