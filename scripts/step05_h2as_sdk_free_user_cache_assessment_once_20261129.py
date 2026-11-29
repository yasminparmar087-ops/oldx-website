#!/usr/bin/env python3
"""H2AS SDK-free immutable USER-cache assessment. Default OFF; no token export."""
from __future__ import annotations
import argparse,configparser,datetime,hashlib,importlib.util,json,os,platform,re,select,sqlite3,stat,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
SQLITE_CONNECT=sqlite3.connect
ROOT=Path("/root")
SCOPE="oldx.h2as.sdk-free-user-cache-assessment.v1"
MARKER=ROOT/".oldx-step05-h2as-user-cache-assessment-once-20261129"
CHILD_MARKER=ROOT/".oldx-step05-h2as-user-cache-child-once-20261129"
EVIDENCE=ROOT/"oldx-h2as-user-cache-assessment-20261129"
HELPER_BLOB="5922b9ca1b33d2a70bdc66cdf2c45ff3e9f2c163"
GUARD_BLOB="ff0d90b05a5143e9ad20f1877af6e33cbd17dddd"
AR_RECEIPT_SHA="b9aeff3479198572e896c30190a318aa550afcb45700610c08233954bddc7886"
SDK_SOURCE={
 "lib/googlecloudsdk/core/credentials/store.py":"0bdb8dbdc2f08bd5016caa937994a65a21b8ec859521c35388348dfb3525b6fa",
 "lib/googlecloudsdk/core/credentials/creds.py":"af6b60dd4e30c7438af090b0556812814881967a90f483a3c294db96da7bc878"}
CREDENTIAL_COLUMNS=[("account_id","TEXT",1),("value","BLOB",0)]
TOKEN_COLUMNS=[("account_id","TEXT",1),("access_token","TEXT",0),("token_expiry","TIMESTAMP",0),
 ("rapt_token","TEXT",0),("id_token","TEXT",0),("regional_access_boundary","TEXT",0),("regional_access_boundary_expiry","TIMESTAMP",0)]
USER_KEYS={"type","client_id","client_secret","refresh_token","revoke_uri","scopes","token_uri","universe_domain"}
CODES=frozenset(("CACHE_VALID_LOCAL_USER_ONLY","CACHE_MISSING","CACHE_SCHEMA_UNSUPPORTED",
 "CACHE_USER_METADATA_UNSUPPORTED","CACHE_OWNER_AMBIGUOUS","CACHE_EXPIRED_OR_INSUFFICIENT",
 "CACHE_WAL_OR_JOURNAL_UNSUPPORTED","CACHE_CHANGED_DURING_READ","SOURCE_CONTRACT_MISMATCH",
 "GUARD_DENIED","GUARD_UNVERIFIED","ASSESSMENT_UNKNOWN","PREFLIGHT_STOP","ASSESSMENT_TIMEOUT"))
class Stop(Exception):
    def __init__(self,code="PREFLIGHT_STOP"):self.code=code;super().__init__(code)
def need(ok,code="PREFLIGHT_STOP"):
    if not ok:raise Stop(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def gitblob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def dependencies():
    loaded=[]
    for name,expected in (("step05_h2ar_sdk_first_denied_event_once_20261129.py",GUARD_BLOB),
                          ("step05_h2ap_cached_owner_token.py",HELPER_BLOB)):
        path=Path(__file__).with_name(name)
        need(not path.is_symlink() and gitblob(path.read_bytes())==expected,"SOURCE_CONTRACT_MISMATCH")
        spec=importlib.util.spec_from_file_location("h2as_"+name[:-3],path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);loaded.append(module)
    return tuple(loaded)
def source_contract(helper):
    need((helper.SDK/"VERSION").read_text().strip()=="594.0.1","SOURCE_CONTRACT_MISMATCH")
    for rel,expected in SDK_SOURCE.items():
        path=helper.SDK/rel
        need(not path.is_symlink() and sha(path.read_bytes())==expected,"SOURCE_CONTRACT_MISMATCH")
def metadata(path):
    s=path.stat(follow_symlinks=False)
    need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and
         s.st_nlink==1 and 0<s.st_size<=32*1024**2,"CACHE_MISSING")
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def no_sidecars(path):
    for suffix in ("-wal","-shm","-journal"):
        p=Path(str(path)+suffix)
        need(not p.exists() and not p.is_symlink(),"CACHE_WAL_OR_JOURNAL_UNSUPPORTED")
def authorize(table):
    functions={"json_valid","json_type","json_extract","length","count","like","typeof"}
    def callback(action,a,b,database,origin):
        if origin is not None:return sqlite3.SQLITE_DENY
        if action==sqlite3.SQLITE_SELECT:return sqlite3.SQLITE_OK
        if action==sqlite3.SQLITE_READ and a in (table,"sqlite_master","sqlite_schema","json_each"):return sqlite3.SQLITE_OK
        if action==sqlite3.SQLITE_FUNCTION and b in functions:return sqlite3.SQLITE_OK
        if action==sqlite3.SQLITE_PRAGMA and a=="table_info" and b==table:return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return callback
def schema(connection,table,columns):
    rows=connection.execute("SELECT name,type,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
    need(len(rows)==1 and rows[0][0]==table and rows[0][1]=="table" and
         type(rows[0][2]) is str and "VIRTUAL" not in rows[0][2].upper(),"CACHE_SCHEMA_UNSUPPORTED")
    actual=[(x[1],x[2].upper(),x[5]) for x in connection.execute("PRAGMA table_info("+table+")")]
    need(actual==columns,"CACHE_SCHEMA_UNSUPPORTED")
def open_cache(path,table,columns):
    # Explicit standard-library connector emits the SAME immutable URI checked
    # by the unchanged frozen audit hook. Never import SDK/store initializers.
    connection=SQLITE_CONNECT(path.as_uri()+"?mode=ro&immutable=1",uri=True,timeout=1,detect_types=0,isolation_level=None)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        # Initialize SQLite's builtin read-only JSON table function without private data.
        connection.execute("SELECT count(*) FROM json_each('{}')").fetchone()
        connection.set_authorizer(authorize(table))
        schema(connection,table,columns)
        return connection
    except BaseException:connection.close();raise
def user_row(connection,owner):
    count=connection.execute("SELECT count(*) FROM credentials WHERE account_id=? OR account_id LIKE ?",(owner,owner+"#%")).fetchone()[0]
    need(count>0,"CACHE_MISSING")
    need(count==1,"CACHE_OWNER_AMBIGUOUS")
    row=connection.execute("SELECT typeof(value),json_valid(value),length(value) FROM credentials WHERE account_id=?",(owner,)).fetchall()
    need(len(row)==1 and row[0][0]=="text" and row[0][1]==1 and 0<row[0][2]<=65536,"CACHE_USER_METADATA_UNSUPPORTED")
    # Only key names and booleans/type/domain/URI leave SQLite. Never SELECT raw
    # credential value/client_secret/refresh_token, or their hashes.
    keys=[x[0] for x in connection.execute("SELECT key FROM credentials,json_each(credentials.value) WHERE account_id=?",(owner,))]
    need(len(keys)==len(USER_KEYS) and set(keys)==USER_KEYS,"CACHE_USER_METADATA_UNSUPPORTED")
    info=connection.execute("""SELECT json_extract(value,'$.type'),json_extract(value,'$.universe_domain'),
      json_extract(value,'$.token_uri'),
      json_type(value,'$.refresh_token')='text' AND length(json_extract(value,'$.refresh_token'))>0,
      json_type(value,'$.client_id')='text' AND length(json_extract(value,'$.client_id'))>0,
      json_type(value,'$.client_secret')='text' AND length(json_extract(value,'$.client_secret'))>0,
      json_type(value,'$.scopes')='array'
      FROM credentials WHERE account_id=?""",(owner,)).fetchone()
    need(info[0]=="authorized_user" and info[1]=="googleapis.com" and
         info[2] in ("https://oauth2.googleapis.com/token","https://accounts.google.com/o/oauth2/token") and
         info[3:]==(1,1,1,1),"CACHE_USER_METADATA_UNSUPPORTED")
    scopes=connection.execute("SELECT json_each.value,json_each.type FROM credentials,json_each(credentials.value,'$.scopes') WHERE account_id=?",(owner,)).fetchall()
    need(scopes and len(scopes)<=32 and all(t=="text" and type(v) is str and len(v)<=200 for v,t in scopes) and
         any(v=="https://www.googleapis.com/auth/cloud-platform" for v,t in scopes),"CACHE_USER_METADATA_UNSUPPORTED")
def token_row(connection,owner,now):
    rows=connection.execute("""SELECT access_token,token_expiry,typeof(access_token),typeof(token_expiry),
      regional_access_boundary IS NULL,regional_access_boundary_expiry IS NULL
      FROM access_tokens WHERE account_id=?""",(owner,)).fetchall()
    need(len(rows)==1,"CACHE_MISSING")
    token,expiry,token_type,expiry_type,no_rab,no_rab_expiry=rows[0]
    need(no_rab==1 and no_rab_expiry==1,"CACHE_USER_METADATA_UNSUPPORTED")
    need(token_type=="text" and type(token) is str and 40<=len(token)<=4096 and
         re.fullmatch(r"[A-Za-z0-9._~+-]+",token) is not None,"CACHE_MISSING")
    need(expiry_type=="text" and type(expiry) is str and
         re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?",expiry) is not None,
         "CACHE_EXPIRED_OR_INSUFFICIENT")
    try:expires=datetime.datetime.fromisoformat(expiry).replace(tzinfo=datetime.timezone.utc)
    except ValueError:raise Stop("CACHE_EXPIRED_OR_INSUFFICIENT") from None
    need(180<=(expires-now).total_seconds()<=3700,"CACHE_EXPIRED_OR_INSUFFICIENT")
    # Internal memory only. No public CLI/pipe mode can export this value.
    return token
def validated_user_token(config,owner,now):
    paths=(config/"credentials.db",config/"access_tokens.db");before=[]
    connections=[]
    try:
        for p in paths:no_sidecars(p);before.append(metadata(p))
        connections=[open_cache(paths[0],"credentials",CREDENTIAL_COLUMNS)]
        connections.append(open_cache(paths[1],"access_tokens",TOKEN_COLUMNS))
        user_row(connections[0],owner);token=token_row(connections[1],owner,now)
        for p,old in zip(paths,before):
            no_sidecars(p);need(metadata(p)==old,"CACHE_CHANGED_DURING_READ")
        return token
    except Stop:raise
    except (sqlite3.Error,OSError):raise Stop("CACHE_SCHEMA_UNSUPPORTED") from None
    finally:
        for connection in connections:connection.close()
def packet(state):
    need(type(state) is str and state in CODES)
    return {"protocol":"H2AS_V1","state":state,"security":"HOLD","production":"OFF_NO_GO"}
def decode(raw):
    def unique(items):
        value={}
        for k,v in items:
            if k in value:raise Stop()
            value[k]=v
        return value
    try:
        need(type(raw) is bytes and 0<len(raw)<=512)
        value=json.loads(raw,object_pairs_hook=unique)
        need(type(value) is dict and set(value)=={"protocol","state","security","production"})
        expected=packet(value["state"]);need(value==expected);return expected
    except BaseException:return packet("ASSESSMENT_UNKNOWN")
def prior(ar):
    raw=ar.private_read(ar.EVIDENCE/"receipt.json")
    need(sha(raw)==AR_RECEIPT_SHA)
    value=json.loads(raw)
    need(value.get("scope")==ar.SCOPE and value.get("result")=="DENIED" and
         value.get("firstDeniedEvent")=="socket.__new__" and value.get("helperBlob")==HELPER_BLOB)
    # The consumed H2AR parent AND child are prerequisites, NEVER reset/execute.
    parent=json.loads(ar.private_read(ar.MARKER));child=json.loads(ar.private_read(ar.CHILD_MARKER))
    need(parent.get("scope")==ar.SCOPE and child.get("scope")==ar.SCOPE and
         parent.get("attempt")==child.get("attempt") and
         re.fullmatch(r"[a-f0-9]{32}",parent.get("attempt","")) is not None and
         parent.get("runnerSha256")==value.get("runnerSha256") and parent.get("helperBlob")==HELPER_BLOB)
    for name in ar.OLD_NAMES:
        p=ROOT/name;need(not p.exists() and not p.is_symlink())
    return sha(raw)
def owner_scope(ar,helper):
    ar.check_owner(helper)
    config=configparser.ConfigParser(interpolation=None)
    config.read_string(ar.private_read(helper.CONFIG/"configurations/config_default",16384).decode())
    need(config.get("core","universe_domain",fallback="googleapis.com")=="googleapis.com")
    for key in ("token_host","client_id","client_secret"):
        need(not config.get("auth",key,fallback=""))
def child(fd,attempt):
    ar,helper=dependencies()
    need(os.geteuid()==0 and type(fd) is int and fd>2 and re.fullmatch(r"[a-f0-9]{32}",attempt or "") is not None)
    need(stat.S_ISFIFO(os.fstat(fd).st_mode) and os.readlink("/proc/self/fd/"+str(fd)).startswith("pipe:["))
    parent=json.loads(ar.private_read(MARKER))
    need(parent.get("scope")==SCOPE and parent.get("attempt")==attempt and parent.get("sourceSha256")==sha(Path(__file__).read_bytes()))
    owner_scope(ar,helper);source_contract(helper)
    ar.write_new(CHILD_MARKER,{"scope":SCOPE,"attempt":attempt,"phase":"ONE_SDK_FREE_CACHE_READ"})
    sent=False
    def publish(value):
        nonlocal sent
        if not sent:sent=True;os.write(fd,json.dumps(value,separators=(",",":")).encode())
    observation=ar.Observation(lambda _value:publish(packet("GUARD_DENIED")))
    try:
        ar.install_observer(helper,observation) # Exact original frozen denial/RO policy.
        token=validated_user_token(helper.CONFIG,helper.OWNER,datetime.datetime.now(datetime.timezone.utc))
        token=None # Assessment only: do not export/use the token, even via IPC.
        source_contract(helper)
        publish(packet("CACHE_VALID_LOCAL_USER_ONLY"))
    except Stop as error:publish(packet(error.code if error.code in CODES else "ASSESSMENT_UNKNOWN"))
    except BaseException:publish(packet("GUARD_UNVERIFIED" if not observation.registered else "ASSESSMENT_UNKNOWN"))
    return 0
def run_child(native,attempt):
    rd,wr=os.pipe();process=None;raw=b""
    try:
        command=[str(native),"-I","-B",str(Path(__file__).resolve()),"--h2as-internal-child","--result-fd",str(wr),"--attempt-id",attempt]
        process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            pass_fds=(wr,),env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"},shell=False)
        os.close(wr);wr=None
        if select.select([rd],[],[],10)[0]:raw=os.read(rd,513)
        return decode(raw) if raw else packet("ASSESSMENT_TIMEOUT")
    except BaseException:return packet("ASSESSMENT_UNKNOWN")
    finally:
        if process is not None:
            try:
                if process.poll() is None:process.kill()
                process.wait(timeout=2)
            except BaseException:pass
        os.close(rd)
        if wr is not None:os.close(wr)
def parent():
    need(platform.system()=="Linux" and "microsoft" in platform.release().lower() and os.geteuid()==0)
    os.umask(0o077)
    for p in (MARKER,CHILD_MARKER,EVIDENCE):need(not p.exists() and not p.is_symlink())
    ar,helper=dependencies();owner_scope(ar,helper);source_contract(helper);old_sha=prior(ar)
    native=Path(sys.executable).resolve(strict=True)
    need(native.stat().st_uid==0 and not native.stat().st_mode&0o022 and os.access(native,os.X_OK))
    with native.open("rb") as f:need(f.read(4)==b"\x7fELF")
    EVIDENCE.mkdir(mode=0o700);attempt=os.urandom(16).hex()
    ar.write_new(MARKER,{"scope":SCOPE,"attempt":attempt,"phase":"ONE_OWNER_APPROVED_SDK_FREE_CACHE_ASSESSMENT",
        "sourceSha256":sha(Path(__file__).read_bytes()),"helperBlob":HELPER_BLOB,"guardBlob":GUARD_BLOB})
    result=run_child(native,attempt)
    ar.write_new(EVIDENCE/"receipt.json",{**result,"scope":SCOPE,"sourceSha256":sha(Path(__file__).read_bytes()),
        "sdkSourceHashes":{"store":SDK_SOURCE["lib/googlecloudsdk/core/credentials/store.py"],
                           "creds":SDK_SOURCE["lib/googlecloudsdk/core/credentials/creds.py"]},
        "helperBlob":HELPER_BLOB,"guardBlob":GUARD_BLOB,"priorReceiptSha256":old_sha})
    print("H2AS_STATE="+result["state"])
    print("H2AS_RECEIPT_SHA256="+sha(ar.private_read(EVIDENCE/"receipt.json")))
    print("H2AS_PRODUCTION=OFF_NO_GO")
    return 0 if result["state"]=="CACHE_VALID_LOCAL_USER_ONLY" else 2
class SafeParser(argparse.ArgumentParser):
    def error(self,message):raise Stop()
def cli(argv=None):
    parser=SafeParser(prog="H2AS",add_help=False)
    parser.add_argument("--owner-approved-h2as-readonly-cache-assessment-once",action="store_true")
    parser.add_argument("--h2as-internal-child",action="store_true")
    parser.add_argument("--result-fd",type=int);parser.add_argument("--attempt-id")
    args=parser.parse_args(argv)
    if args.h2as_internal_child:
        try:return child(args.result_fd,args.attempt_id)
        except BaseException:return 2
    if not args.owner_approved_h2as_readonly_cache_assessment_once:
        print("H2AS=OFF_NEW_READONLY_CACHE_APPROVAL_REQUIRED");return 0
    need(args.result_fd is None and args.attempt_id is None)
    return parent()
if __name__=="__main__":
    try:exit_code=cli()
    except BaseException:
        print("H2AS_STATE=PREFLIGHT_STOP");exit_code=2
    sys.exit(exit_code)
