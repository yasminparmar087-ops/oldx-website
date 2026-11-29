"""H2AV NEW offline proof-chain, bounded clock/transport and runtime-gate tests only."""
import base64,contextlib,datetime,hashlib,io,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2av_runtime_only_once_20261129 as r
import step05_h2av_runtime_support as s
import step05_h2av_retained_proofs as g
from step05_h2am_acceptance_support import HISTORIC_COUNTS,scan_report
NOW=datetime.datetime(2026,11,29,18,tzinfo=datetime.timezone.utc)
class Clock:
    def __init__(self):self.t=0
    def now(self):return self.t
    def sleep(self,n):self.t+=n
class Process:
    def __init__(self,clock,data=b"",delay=0,code=0):
        self.clock=clock;self.end=clock.t+delay;self.exit=code;self.returncode=None
        self.stdout=io.BytesIO(data);self.stderr=io.BytesIO();self.stdin=io.BytesIO();self.kills=0
    def poll(self):
        if self.returncode is None and self.clock.t>=self.end:self.returncode=self.exit
        return self.returncode
    def wait(self,timeout=0):return self.poll()
    def kill(self):self.kills+=1;self.returncode=-9
class H2AV(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.stack=contextlib.ExitStack()
    def tearDown(self):self.stack.close();self.tmp.cleanup()
    def route(self,obj,**values):self.stack.enter_context(patch.multiple(obj,**values))
    def write(self,path,value):
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        path.write_bytes(value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
        path.chmod(0o600);return path
    def fixture(self):
        parent_dir=self.root/"oldx-h2au-recovery-20261129";(parent_dir/"proofs").mkdir(parents=True,mode=0o700);parent_dir.chmod(0o700)
        prior=self.root/"oldx-h2au-runtime-selective-20261129T173000Z-aaaaaaaa";prior.mkdir(mode=0o700)
        configs={};rawconfigs={};manifests={};pins={};refs={};roles={}
        for role in r.PINS:
            cfg={"os":"linux","architecture":"amd64","config":{"User":"65532:65532","WorkingDir":"/app","Entrypoint":["/nodejs/bin/node"],
                "Cmd":["functions/staging-marketplace/four-role/"+role+".mjs"],"Env":["OLDX_H2AH_ENABLED=false"]},
                "rootfs":{"type":"layers","diff_ids":["sha256:"+"d"*64]},"padding":""}
            initial=json.dumps(cfg,separators=(",",":")).encode();cfg["padding"]="x"*(32372-len(initial))
            raw=json.dumps(cfg,separators=(",",":")).encode();self.assertEqual(len(raw),32372)
            configs[role]=cfg;rawconfigs[role]=raw
            m={"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
                "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:"+g.sha(raw),"size":len(raw)},
                "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:"+"e"*64,"size":1}]}
            body=json.dumps(m).encode();manifests[role]=body;pins[role]=(role,g.sha(body));refs[role]="unit/"+role+"@sha256:"+g.sha(body)
            value={"status":"COMPLETE","ref":refs[role],"requestCount":1,"httpStatus":200,"persisted":True,
                "rawFile":role+"-child-manifest.json","rawSha256":g.sha(body),"canonicalConfigDigest":m["config"]["digest"]}
            roles[role]=value;self.write(parent_dir/(role+"-receipt.json"),value);self.write(parent_dir/"proofs"/value["rawFile"],body)
        config_id="sha256:"+g.sha(rawconfigs["mediator"])
        matches=[{"vulnerability":{"id":"UNIT-"+severity+"-"+str(i),"severity":severity}} for severity,count in HISTORIC_COUNTS.items() for i in range(count)]
        report=json.dumps({"source":{"type":"image","target":{"userInput":refs["mediator"],"imageID":config_id,
            "config":base64.b64encode(rawconfigs["mediator"]).decode()}},"matches":matches}).encode()
        child={"scope":g.RUNTIME_SCOPE,"planDigest":g.plan(refs),"outcome":"STOP_PARTIAL_NO_AUTOMATIC_RETRY",
               "failure":{"code":"COMMAND_FAILED","detail":{"stage":"EXISTING_DB","exitCode":-9,"timedOut":True,"truncated":True,"stdout":"","stderr":""}}}
        child_raw=self.write(prior/"summary.json",child).read_bytes()
        log=("H2AU_RUNTIME_OUTCOME=STOP_PARTIAL_NO_AUTOMATIC_RETRY\nH2AU_RUNTIME_SUMMARY_SHA256="+g.sha(child_raw)+
             "\nH2AU_RUNTIME_PRIVATE_EVIDENCE=/root/"+prior.name+"\n").encode()
        self.write(parent_dir/"private-h2au-runtime-output.log",log)
        handoff={"status":"STOP","exitCode":2,"timedOutOrOutputLimit":False,"outcome":"UNKNOWN","outputSha256":g.sha(log)}
        self.write(parent_dir/"private-h2au-runtime-child-result.json",handoff)
        parent={"scope":g.PARENT_SCOPE,"outcome":"STOP_NO_AUTOMATIC_RETRY","failureCode":"H2AO_STOP_NO_RETRY",
            "security":"HOLD","production":"OFF_NO_GO","mediatorScan":"HISTORICAL_57_NO_RESCAN","handoff":handoff,"roles":roles}
        p=self.write(parent_dir/"summary.json",parent)
        self.route(g,PARENT_SHA=g.sha(p.read_bytes()),REPORT_SHA=g.sha(report),MED_CONFIG=config_id)
        self.write(prior/"command-0002.json",{"stage":"[PRIVATE_PATH] db status","exitCode":-9,"timedOut":True,"reason":"TIMEOUT","truncated":True,"elapsedMs":30050})
        hashes={"step05_h2au_recovery_runtime_once_20261129.py":g.AU_RUNTIME_SHA}
        for name in ("step05_h2am_acceptance_support.py","step05_h2am_selective_acceptance_once_20261128.py","step05_h2ao_oci_identity.py"):
            hashes[name]=g.sha((BASE/"scripts"/name).read_bytes())
        self.write(prior/"source-hashes.json",hashes)
        self.write(self.root/".oldx-step05-h2au-runtime-local-readonly-preflight-once-20261129",{"scope":g.plan(refs),"started":True,"attempt":"a"*32})
        self.write(self.root/".oldx-step05-h2au-source-preflight-once-20261129",{"scope":g.AUTH_SCOPE,"phase":"PREFLIGHT_CONSUMED","sourceSha256":g.AU_SOURCE_SHA})
        self.write(self.root/".oldx-step05-h2au-supported-owner-auth-once-20261129",{"scope":g.AUTH_SCOPE,"sourceSha256":g.AU_SOURCE_SHA,"attempt":"b"*32,
            "approvals":["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"]})
        self.write(self.root/".oldx-step05-h2au-sdk-free-reader-once-20261129",{"scope":g.AUTH_SCOPE,"attempt":"b"*32,"phase":"GUARDED_CACHE_READ_ONCE"})
        self.write(parent_dir/"auth-result.json",{"scope":g.AUTH_SCOPE,"attempt":"b"*32,"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"})
        self.write(self.root/".oldx-step05-h2au-four-child-proofs-once-20261129",{"scope":g.PARENT_SCOPE,"refs":refs,"evidence":str(parent_dir)})
        return types.SimpleNamespace(refs=refs,pins=pins,report=report,configs=configs,rawconfigs=rawconfigs,manifests=manifests,parent=parent_dir,prior=prior)
    def command(self,delay,timeout=180,data=b"{}"):
        clock=Clock();process=Process(clock,data,delay);records=[]
        session=types.SimpleNamespace(require=lambda:None);store=types.SimpleNamespace(command=records.append)
        with patch.object(s.subprocess,"Popen",return_value=process) as pop,patch.object(s.time,"monotonic",side_effect=clock.now),patch.object(s.time,"sleep",side_effect=clock.sleep):
            result=s.Commands(session,store,{"HOME":"UNIT_EMPTY"}).call(["grype","db","status","-o","json"],timeout=timeout)
        self.assertEqual(pop.call_count,1);self.assertFalse(pop.call_args.kwargs["shell"])
        return result,process,records
    def test_01_production_pins_timeout_default_off_and_no_auth_registry_capability(self):
        self.assertEqual(g.PARENT_SHA,"909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1")
        self.assertEqual(g.REPORT_SHA,"e89c68fb7838173cbcca4ac3c365584e63a370480867961ac866065bbe6e3f92")
        self.assertEqual(s.DB_STATUS_TIMEOUT,180);self.assertEqual(s.DB_MAX_AGE_SECONDS,120*3600)
        with patch.object(r,"verify_retained",side_effect=AssertionError("NO_REAL_EVIDENCE")),contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(r.cli([]),0)
        self.assertIn("OFF_NEW_RUNTIME",out.getvalue())
        source=Path(r.__file__).read_text()
        for forbidden in ("fetch_one_mediator_manifest","oauth_token_fd","urllib","load_token","auth print-access-token","docker pull"):
            self.assertNotIn(forbidden,source)
        self.assertIs(r.Commands,s.Commands)
    def test_02_all_four_retained_proofs_and_pinned_log_child_chain_are_read_only_verified(self):
        f=self.fixture();before={str(p):g.sha(p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        result=g.verify(self.root,f.refs,f.pins,f.report)
        self.assertEqual(result["manifests"],f.manifests);self.assertEqual(len(result["proofSha256"]),4)
        self.assertEqual(before,{str(p):g.sha(p.read_bytes()) for p in self.root.rglob("*") if p.is_file()})
    def test_03_raw_manifest_and_role_receipt_tampering_fail_without_refetch(self):
        f=self.fixture();p=f.parent/"proofs/backend-child-manifest.json";p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaisesRegex(r.Stop,"HASH_MISMATCH"):g.verify(self.root,f.refs,f.pins,f.report)
        p.write_bytes(f.manifests["backend"]);value=json.loads((f.parent/"reader-receipt.json").read_bytes());value["httpStatus"]=403
        self.write(f.parent/"reader-receipt.json",value)
        with self.assertRaisesRegex(r.Stop,"RECEIPT_DRIFT"):g.verify(self.root,f.refs,f.pins,f.report)
    def test_04_parent_log_and_runtime_summary_hash_binding_reject_mutation(self):
        f=self.fixture();p=f.parent/"private-h2au-runtime-output.log";old=p.read_bytes();p.write_bytes(old+b"UNIT_SECRET")
        with self.assertRaisesRegex(r.Stop,"LOG_SHA"):g.verify(self.root,f.refs,f.pins,f.report)
        p.write_bytes(old);p=f.prior/"summary.json";p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaisesRegex(r.Stop,"SUMMARY_SHA"):g.verify(self.root,f.refs,f.pins,f.report)
    def test_05_old_main_runtime_or_role_scan_presence_blocks_new_continuation(self):
        f=self.fixture();p=self.write(self.root/".oldx-step05-h2au-runtime-selective-continuation-once-20261129",{"consumed":True})
        with self.assertRaisesRegex(r.Stop,"ATTEMPT_FOUND"):g.verify(self.root,f.refs,f.pins,f.report)
        old=p.read_bytes();p.unlink();self.write(f.prior/"gateway-grype.json",b"UNIT_PARTIAL_SCAN")
        with self.assertRaisesRegex(r.Stop,"ATTEMPT_FOUND"):g.verify(self.root,f.refs,f.pins,f.report)
        self.assertEqual(old,b'{\n  "consumed": true\n}\n')
    def test_06_historic_report_and_mediator_config_are_not_substituted(self):
        f=self.fixture()
        with self.assertRaisesRegex(r.Stop,"REPORT_SHA"):g.verify(self.root,f.refs,f.pins,f.report+b" ")
        with patch.object(g,"MED_CONFIG","sha256:"+"f"*64),self.assertRaises(r.Stop):g.verify(self.root,f.refs,f.pins,f.report)
    def test_07_db_status_slower_than_30_but_under_180_is_not_killed(self):
        value,process,records=self.command(45)
        self.assertEqual(value.need("EXISTING_DB"),"{}");self.assertEqual(process.kills,0)
        self.assertFalse(value.timed_out);self.assertFalse(value.truncated);self.assertGreaterEqual(records[0]["elapsedMs"],45000)
    def test_08_180_timeout_is_not_byte_truncation_and_never_retries(self):
        value,process,records=self.command(999)
        self.assertEqual(value.code,-9);self.assertEqual(process.kills,1);self.assertTrue(value.timed_out)
        self.assertFalse(value.truncated);self.assertFalse(value.byte_overflow);self.assertEqual(value.reason,"TIMEOUT")
        with self.assertRaises(r.Stop):value.need("EXISTING_DB")
    def test_09_true_byte_overflow_is_distinct_from_timeout_and_still_fails_closed(self):
        value,process,records=self.command(1,data=b"x"*(s.CAPTURE_LIMIT+20))
        self.assertTrue(value.truncated);self.assertTrue(value.byte_overflow);self.assertFalse(value.timed_out)
        self.assertEqual(len(value.stdout),s.CAPTURE_LIMIT)
        with self.assertRaises(r.Stop):value.need("EXISTING_DB")
    def database(self):
        db=self.root/"db";(db/"6").mkdir(parents=True,mode=0o700);db.chmod(0o700)
        self.write(db/"6/vulnerability.db",b"UNIT_NOT_REAL_DATABASE")
        return db,{"valid":True,"schemaVersion":"6.0.0","built":"2026-11-29T17:00:00Z","path":str(db/"6/vulnerability.db")}
    def test_10_explicit_hash_age_offline_flags_and_v01221_status_schema(self):
        db,value=self.database();cfg=s.db_config(db)
        self.assertIs(cfg["db"]["validate-by-hash-on-start"],True);self.assertIs(cfg["db"]["validate-age"],True)
        self.assertIs(cfg["db"]["auto-update"],False);self.assertFalse(cfg["check-for-app-update"]);self.assertFalse(cfg["external-sources"]["enable"])
        self.assertEqual(s.validate_db(value,db,NOW)["ageSeconds"],3600)
    def test_11_stale_invalid_wrong_path_and_future_db_status_stop_without_update(self):
        db,value=self.database()
        for bad in ({**value,"valid":False},{**value,"error":"UNIT_PRIVATE_ERROR"},{**value,"schemaVersion":"5.0.0"},
            {**value,"built":"2026-11-20T00:00:00Z"},{**value,"built":"2026-11-30T00:00:00Z"},{**value,"path":"/UNIT_WRONG"}):
            with self.assertRaises(r.Stop):s.validate_db(bad,db,NOW)
    def test_12_consumed_new_preflight_marker_blocks_without_touching_old_markers(self):
        self.route(r,ROOT=self.root,MARKER=self.root/"av-main",PREFLIGHT_MARKER=self.root/"av-pre",GLOBAL=self.root/"av-global")
        self.write(r.PREFLIGHT_MARKER,{"consumed":True});old=r.PREFLIGHT_MARKER.read_bytes()
        with patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"release",return_value="microsoft"),self.assertRaises(r.Stop):
            r.cli(["--owner-approved-h2av-runtime-only-once"])
        self.assertEqual(r.PREFLIGHT_MARKER.read_bytes(),old);self.assertFalse(r.MARKER.exists())
    def test_13_reader_capture_failure_is_not_reported_as_output_overflow_or_printed(self):
        class BadPipe(io.BytesIO):
            def read(self,*a):raise OSError("UNIT_PRIVATE_PATH_TOKEN")
        clock=Clock();p=Process(clock,b"",0);p.stdout=BadPipe();records=[]
        with patch.object(s.subprocess,"Popen",return_value=p),contextlib.redirect_stderr(io.StringIO()) as err:
            result=s.Commands(types.SimpleNamespace(require=lambda:None),types.SimpleNamespace(command=records.append),{}).call(["grype","db","status"])
        self.assertTrue(result.capture_incomplete);self.assertFalse(result.truncated);self.assertEqual(err.getvalue(),"")
        with self.assertRaises(r.Stop):result.need("EXISTING_DB")
    def orchestrate(self,db_delay,acceptance):
        f=self.fixture();db,status=self.database();status["built"]=datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00","Z")
        bin=self.root/"bin";bin.mkdir()
        for name in ("docker","grype"):p=bin/name;p.write_bytes(b"\x7fELFUNIT_NO_EXEC");p.chmod(0o700)
        self.route(r,ROOT=self.root,PINS=f.pins,REFS=f.refs,MARKER=self.root/"av-main",PREFLIGHT_MARKER=self.root/"av-pre",GLOBAL=self.root/"av-global",DB=db,GRYPE=bin/"grype")
        self.route(r.old,HISTORIC_RAW_SHA256=g.sha(f.report))
        calls=[];clock=Clock()
        def spawn(args,**kw):
            calls.append(args);self.assertFalse(kw["shell"])
            if args[1:2]==["info"]:return Process(clock,b"linux\n",.1)
            if args[1:3]==["db","status"]:return Process(clock,json.dumps(status).encode(),db_delay)
            if args[1:3]==["image","inspect"]:
                role=next(role for role,ref in f.refs.items() if ref==args[3]);cfg=f.configs[role]
                row={"Id":"sha256:"+g.sha(f.rawconfigs[role]),"RepoDigests":[f.refs[role]],"Os":"linux","Architecture":"amd64",
                    "Config":cfg["config"],"RootFS":{"Type":"layers","Layers":cfg["rootfs"]["diff_ids"]}}
                return Process(clock,json.dumps([row]).encode(),.1)
            raise AssertionError("UNEXPECTED_ACTUAL_OPERATION")
        with patch.object(r,"history",return_value=(f.report,scan_report(f.report,f.refs["mediator"],historical=True),{})),patch.object(r,"owner_scope",return_value={"unit":"NO_AUTH"}),patch.object(r,"Acceptance",acceptance),patch.dict(os.environ,{"PATH":str(bin)}),patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"release",return_value="microsoft"),patch.object(s.subprocess,"Popen",side_effect=spawn),patch.object(s.time,"monotonic",side_effect=clock.now),patch.object(s.time,"sleep",side_effect=clock.sleep),contextlib.redirect_stdout(io.StringIO()) as out:
            code=r.cli(["--owner-approved-h2av-runtime-only-once"])
        return code,calls,out.getvalue(),f
    def test_14_actual_runtime_cli_db_timeout_never_consumes_main_or_starts_runtime_scan(self):
        class Forbidden:
            def __init__(self,*args):raise AssertionError("RUNTIME_MUST_NOT_START")
        code,calls,out,f=self.orchestrate(999,Forbidden)
        self.assertEqual(code,2);self.assertEqual(len(calls),2);self.assertFalse(r.MARKER.exists());self.assertFalse(r.GLOBAL.exists())
        self.assertIn("H2AV_RUNTIME_TIMEOUT=True",out);self.assertIn("H2AV_RUNTIME_OUTPUT_TRUNCATED=False",out)
        self.assertTrue(r.PREFLIGHT_MARKER.exists())
    def test_15_actual_runtime_cli_valid_db_local_image_binding_and_conditional_role_order(self):
        order=[]
        class OfflineAcceptance(r.Acceptance):
            def scan(self,role):
                if role=="mediator":raise AssertionError("NEVER_RESCAN_MEDIATOR")
                order.append("scan:"+role)
            def runtime(self,role,image_id):order.append("runtime:"+role)
        code,calls,out,f=self.orchestrate(45,OfflineAcceptance)
        self.assertEqual(code,0);self.assertEqual(len(calls),6)
        self.assertEqual(order,["runtime:mediator","scan:gateway","runtime:gateway","scan:backend","runtime:backend","scan:reader","runtime:reader"])
        self.assertTrue(r.MARKER.exists());self.assertTrue(r.GLOBAL.exists())
        self.assertIn("H2AV_RUNTIME_PRODUCTION=OFF_NO_GO",out)
    def test_16_original_scan_guard_and_local_image_identity_are_not_bypassed(self):
        with self.assertRaisesRegex(r.Stop,"MEDIATOR_RESCAN_FORBIDDEN"):r.Acceptance.scan(types.SimpleNamespace(),"mediator")
        row={"Id":"sha256:"+"a"*64,"RepoDigests":[r.REFS["mediator"]],"Os":"linux","Architecture":"arm64","Config":{}}
        with self.assertRaises(r.Stop):r.local_contract(row,"mediator",r.REFS["mediator"])

    def test_17_actual_isolated_default_off_cold_start_and_identity_source_tamper_are_private(self):
        import subprocess,shutil
        bundle=self.root/"cold";bundle.mkdir()
        for name in (Path(r.__file__).name,*r.FROZEN):
            shutil.copyfile(BASE/"scripts"/name,bundle/name)
        command=[sys.executable,"-I","-B",str(bundle/Path(r.__file__).name)]
        good=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        self.assertEqual(good.returncode,0);self.assertEqual(good.stderr,b"")
        self.assertEqual(good.stdout,b"H2AV_RUNTIME=OFF_NEW_RUNTIME_ONLY_APPROVAL_REQUIRED\n")
        p=bundle/"step05_h2ao_oci_identity.py";p.write_bytes(p.read_bytes()+b"\n# UNIT_DRIFT\n")
        bad=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        self.assertEqual(bad.returncode,2);self.assertEqual(bad.stderr,b"")
        self.assertEqual(bad.stdout,b"H2AV_RUNTIME_STOP=FROZEN_SOURCE_DRIFT\n")
        self.assertNotIn(str(self.root).encode(),bad.stdout)
if __name__=="__main__":unittest.main()
