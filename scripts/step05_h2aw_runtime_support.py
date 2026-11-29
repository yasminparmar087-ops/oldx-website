"""H2AV bounded local command capture. Frozen H2AM policy reused; no IO at import."""
from __future__ import annotations
import datetime,json,os,re,stat,subprocess,threading,time
from pathlib import Path
from step05_h2am_acceptance_support import Stop,Result as FrozenResult,CAPTURE_LIMIT,REPORT_LIMIT,sanitized
DB_STATUS_TIMEOUT=180
DB_MAX_AGE_SECONDS=120*3600
class Result(FrozenResult):
    def error(self,stage):
        value=super().error(stage)
        return {**value,"reason":getattr(self,"reason",None),"byteOverflow":getattr(self,"byte_overflow",False),
                "captureIncomplete":getattr(self,"capture_incomplete",False)}
    def need(self,stage):
        if getattr(self,"reason",None) is not None or getattr(self,"capture_incomplete",False):
            raise Stop("COMMAND_FAILED",self.error(stage))
        return super().need(stage)
class Commands:
    def __init__(self,session,store,env,binaries=None):
        self.session=session;self.store=store;self.env=env;self.binaries=binaries or {}
    def call(self,args,*,timeout=30,input_bytes=None,stdout_file=None):
        self.session.require()
        if args[0] not in ("docker","grype"):raise Stop("COMMAND_OUTSIDE_SCOPE")
        args=[self.binaries.get(args[0],args[0]),*args[1:]]
        started=time.monotonic();out=bytearray();err=bytearray();overflow=[False];incomplete=False
        output=None;p=None;timed_out=False;reason=None;threads=[];capture_failed=[False]
        def drain(pipe,target):
            try:
                while True:
                    part=pipe.read(4096)
                    if not part:break
                    remaining=CAPTURE_LIMIT-len(target);target.extend(part[:max(0,remaining)])
                    if len(part)>remaining:overflow[0]=True
            except BaseException:capture_failed[0]=True
            finally:
                try:pipe.close()
                except BaseException:capture_failed[0]=True
        try:
            if stdout_file:
                output=open(stdout_file,"xb");os.chmod(stdout_file,0o600)
            p=subprocess.Popen(args,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,env=self.env,shell=False)
            if not output:
                t=threading.Thread(target=drain,args=(p.stdout,out),daemon=True);t.start();threads.append(t)
            t=threading.Thread(target=drain,args=(p.stderr,err),daemon=True);t.start();threads.append(t)
            if input_bytes is not None:
                try:p.stdin.write(input_bytes);p.stdin.close()
                except BrokenPipeError:pass
            while p.poll() is None:
                if time.monotonic()-started>=timeout:
                    timed_out=True;reason="TIMEOUT";p.kill();break
                if stdout_file and Path(stdout_file).stat().st_size>REPORT_LIMIT:
                    reason="REPORT_SIZE_LIMIT";p.kill();break
                time.sleep(0.02)
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:timed_out=True;reason="CHILD_EXIT_UNKNOWN"
        except OSError:reason="OS_ERROR"
        finally:
            if p is not None and p.poll() is None:
                try:p.kill();p.wait(timeout=2)
                except BaseException:incomplete=True
            if output:output.flush();os.fsync(output.fileno());output.close()
            for t in threads:
                t.join(timeout=2)
                if t.is_alive():incomplete=True
            incomplete=incomplete or capture_failed[0]
        result=Result(p.returncode if p else None,out.decode("utf8","replace"),err.decode("utf8","replace"),
            timed_out,overflow[0] or reason=="REPORT_SIZE_LIMIT")
        result.reason=reason;result.byte_overflow=overflow[0];result.capture_incomplete=incomplete
        logged=result.error(" ".join(args[:3]))
        if "inspect" in args:logged["stdout"]="[STRUCTURED_INSPECT_SAVED_AS_ALLOWLIST_ONLY]"
        logged.update({"elapsedMs":int((time.monotonic()-started)*1000),"outputFile":Path(stdout_file).name if stdout_file else None})
        self.store.command(logged);return result
def db_config(db):
    return {"check-for-app-update":False,"external-sources":{"enable":False},
        "db":{"auto-update":False,"cache-dir":str(db),"require-update-check":False,
              "validate-by-hash-on-start":True,"validate-age":True,"max-allowed-built-age":"120h0m0s"}}
def validate_db(value,db,now=None):
    if not isinstance(value,dict):raise Stop("EXISTING_DB_STATUS_SCHEMA_UNKNOWN")
    status=value.get("status") if isinstance(value.get("status"),dict) else value
    if status.get("valid") is not True or status.get("error") not in (None,""):raise Stop("EXISTING_DB_NOT_EXPLICITLY_VALID_NO_DOWNLOAD")
    if not isinstance(status.get("schemaVersion"),str) or re.fullmatch(r"v6\.[0-9]+\.[0-9]+",status["schemaVersion"]) is None:
        raise Stop("EXISTING_DB_SCHEMA_UNSUPPORTED")
    built=status.get("built")
    if not isinstance(built,str):raise Stop("EXISTING_DB_BUILT_MISSING")
    try:stamp=datetime.datetime.fromisoformat(built.replace("Z","+00:00"))
    except ValueError:raise Stop("EXISTING_DB_BUILT_INVALID") from None
    if stamp.tzinfo is None or stamp.utcoffset()!=datetime.timedelta(0):raise Stop("EXISTING_DB_BUILT_NOT_UTC")
    now=now or datetime.datetime.now(datetime.timezone.utc);age=(now-stamp).total_seconds()
    if not 0<=age<=DB_MAX_AGE_SECONDS:raise Stop("EXISTING_DB_AGE_INVALID_NO_UPDATE")
    expected=Path(db)/"6/vulnerability.db";actual=status.get("path")
    if actual!=str(expected) or expected.is_symlink():raise Stop("EXISTING_DB_PATH_IDENTITY_DRIFT")
    root=Path(db);component=root
    for name in ("6","vulnerability.db"):
        component=component/name
        s=component.stat(follow_symlinks=False)
        if stat.S_ISLNK(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o022:raise Stop("EXISTING_DB_FILE_OWNER_MODE")
    if not expected.is_file():raise Stop("EXISTING_DB_FILE_MISSING")
    return {"valid":True,"schemaVersion":status["schemaVersion"],"built":built,"ageSeconds":int(age),
            "hashValidation":"GRYPE_STATUS_SUCCESS_WITH_EXPLICIT_HASH_VALIDATION","autoUpdate":False}
