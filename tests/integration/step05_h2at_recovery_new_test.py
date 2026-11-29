"""H2AT NEW focused offline tests: fabricated caches and source/transport doubles ONLY."""
import contextlib,datetime,hashlib,io,json,os,sqlite3,subprocess,sys,tempfile,time,types,unittest
from pathlib import Path
from unittest.mock import patch,Mock
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2at_owner_auth_four_proofs_off_once_20261129 as d
TOKEN="UNIT_TOKEN_"+"t"*70
FLAGS=["--owner-approved-h2at-user-auth-cache-write-once","--owner-approved-h2at-four-pinned-gets-once","--owner-approved-h2at-conditional-off-runtime-once"]
class H2AT(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.base,self.reader,self.ar,self.helper,self.aq,self.ap=d.libraries()
    def tearDown(self):self.tmp.cleanup()
    def local(self):
        return patch.multiple(d,ROOT=self.root,AUTH_MARKER=self.root/"auth",CHILD_MARKER=self.root/"child",PROOF_MARKER=self.root/"proof",EVIDENCE=self.root/"evidence")
    def test_01_all_three_new_approvals_required_before_any_source_or_auth_access(self):
        for flags in ([],FLAGS[:1],FLAGS[:2],[FLAGS[0],FLAGS[2]]):
            with patch.object(d,"execute",side_effect=AssertionError("NO_EXEC")),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(d.cli(flags),0);self.assertIn("OFF_THREE",out.getvalue())
        with patch.object(d,"execute",return_value=19) as run:self.assertEqual(d.cli(FLAGS),19);run.assert_called_once()
    def test_02_supported_auth_command_is_scoped_noninteractive_no_token_output_logs_or_adc(self):
        py=Path("/unit/native/python");helper=types.SimpleNamespace(OWNER="UNIT_OWNER",SDK=Path("/unit/sdk"),CONFIG=Path("/unit/private/config"))
        cmd,env=d.auth_spec(helper,py)
        self.assertIn("--account=UNIT_OWNER",cmd);self.assertIn("--project=oldx-staging",cmd)
        self.assertEqual(cmd[3:5],["auth","print-access-token"]);self.assertIn("--format=none",cmd)
        self.assertEqual(env["CLOUDSDK_CORE_DISABLE_FILE_LOGGING"],"true");self.assertEqual(env["CLOUDSDK_CORE_MAX_LOG_DAYS"],"0")
        self.assertEqual(env["CLOUDSDK_CORE_LOG_HTTP"],"false")
        for prohibited in ("login","--force","--update-adc","--scopes","--impersonate-service-account","--access-token-file"):
            self.assertNotIn(prohibited,cmd)
        self.assertNotIn(TOKEN,json.dumps([cmd,env]))
        proc=Mock();proc.wait.return_value=0;proc.poll.return_value=0
        with patch.object(d.subprocess,"Popen",return_value=proc) as pop:d.supported_auth(helper,py)
        kw=pop.call_args.kwargs
        self.assertEqual((kw["stdin"],kw["stdout"],kw["stderr"]),(subprocess.DEVNULL,)*3)
        self.assertFalse(kw["shell"]);self.assertTrue(kw["start_new_session"]);proc.wait.assert_called_once_with(timeout=90)
    def test_03_auth_reauth_failure_and_timeout_do_not_retry_or_start_reader(self):
        proc=Mock();proc.wait.return_value=1;proc.poll.return_value=1
        with patch.object(d.subprocess,"Popen",return_value=proc) as pop:
            with self.assertRaisesRegex(d.Stop,"REAUTH_REQUIRED"):d.supported_auth(self.helper,Path("/unit/python"))
            self.assertEqual(pop.call_count,1)
        proc=Mock();proc.pid=123;proc.poll.return_value=None
        proc.wait.side_effect=[subprocess.TimeoutExpired("UNIT",90),0]
        with patch.object(d.subprocess,"Popen",return_value=proc) as pop,patch.object(d.os,"killpg") as kill:
            with self.assertRaisesRegex(d.Stop,"TIMEOUT_PARTIAL"):d.supported_auth(self.helper,Path("/unit/python"))
            self.assertEqual(pop.call_count,1);kill.assert_called_once_with(123,d.signal.SIGKILL)
    def test_04_memory_ipc_rejects_expired_missing_schema_and_extra_or_duplicate_token_fields(self):
        for code in ("CACHE_EXPIRED_OR_INSUFFICIENT","CACHE_MISSING","CACHE_SCHEMA_UNSUPPORTED","GUARD_DENIED"):
            with self.assertRaisesRegex(d.Stop,code):d.packet(json.dumps({"stop":code}).encode())
        good={"protocol":"H2AT_TOKEN_V1","token":TOKEN,"checkedAt":time.time()}
        self.assertEqual(d.packet(json.dumps(good).encode())["token"],TOKEN)
        for obj in ({**good,"extra":TOKEN},{**good,"checkedAt":time.time()-20},{**good,"token":"bad"},{**good,"checkedAt":True}):
            with self.assertRaises(d.Stop):d.packet(json.dumps(obj).encode())
        with self.assertRaises(d.Stop):d.packet(b'{"token":"a","token":"b"}')
    def test_05_all_new_consumed_markers_and_runtime_ledgers_stop_without_old_reset(self):
        with self.local():
            d.unused()
            for name in ("auth","child","proof","evidence",".oldx-step05-h2at-runtime-image-evidence-20261129"):
                p=self.root/name;p.write_text("CONSUMED")
                with self.assertRaisesRegex(d.Stop,"CONSUMED"):d.unused()
                self.assertEqual(p.read_text(),"CONSUMED");p.unlink() # synthetic fixture only
    def test_06_source_and_sdk_drift_stop_before_auth(self):
        d.verify_sources(BASE)
        p=self.root/"scripts";p.mkdir()
        with patch.object(d,"BLOBS",{"scripts/a.py":"0"*40}):
            (p/"a.py").write_text("UNIT")
            with self.assertRaisesRegex(d.Stop,"SOURCE_DRIFT"):d.verify_sources(self.root)
        helper=types.SimpleNamespace(SDK=self.root)
        for path in d.SDK_EXTRA:
            p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"UNIT_DRIFT")
        with patch.object(self.reader,"source_contract"),self.assertRaisesRegex(d.Stop,"SDK_SOURCE_DRIFT"):d.sdk_contract(self.reader,helper)
    def test_07_source_pin_and_four_images_remain_exact_no_mutating_old_cli(self):
        self.assertEqual(d.BLOBS[d.RUNTIME_PATH],d.RUNTIME_BLOB)
        self.assertEqual(self.ap.PINS["mediator"][1],"01b5d063a7836e736dda0d0f7fc32a2a78ee39bcee64d3ef3ccc22de10e6cfbe")
        self.assertEqual(len(self.ap.PINS),4);self.assertEqual(self.aq.RUNTIME_BLOB,"23c4fd5edf35799522361b69d1dc9d04a0be8e39")
        self.assertNotIn("exec(",Path(d.__file__).read_text());self.assertNotIn("auth login",Path(d.__file__).read_text())
    def test_08_config_unknown_override_and_changed_evidence_block(self):
        config=self.root/"config";(config/"configurations").mkdir(parents=True)
        (config/"active_config").write_text("default");p=config/"configurations/config_default"
        p.write_text("[core]\naccount=UNIT_OWNER\nproject=oldx-staging\n[proxy]\naddress=UNIT_UNTRUSTED\n")
        for f in (config/"active_config",p):f.chmod(0o600)
        ar=types.SimpleNamespace(private_read=lambda p,limit=0:Path(p).read_bytes())
        helper=types.SimpleNamespace(CONFIG=config)
        with patch.object(self.reader,"owner_scope"),self.assertRaisesRegex(d.Stop,"OVERRIDES"):d.config_scope(self.reader,ar,helper)
        with self.assertRaisesRegex(d.Stop,"CHANGED"):d.unchanged(ar,{str(p):"0"*64})
    def setup_proofs(self,bad=None):
        identity=d.load(BASE/"scripts/step05_h2ao_oci_identity.py","unit_identity")
        raws={};pins={};refs={}
        for role in self.ap.PINS:
            m={"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
               "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:"+"a"*64,"size":1},
               "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:"+"b"*64,"size":1}],"annotations":{"unit":role}}
            raw=json.dumps(m).encode();raws[role]=raw;pins[role]=(role,d.sha(raw));refs[role]="unit/"+role+"@sha256:"+d.sha(raw)
        calls=[]
        def fetch(role,token):
            calls.append(role);self.assertEqual(token,TOKEN)
            if role==bad:raise self.ap.Stop("HTTP_AUTH_DNS_TLS_OR_TIMEOUT_NO_RETRY")
            return raws[role],{"status":200,"type":"application/vnd.oci.image.manifest.v1+json","digest":refs[role].split("@")[1]}
        return identity,raws,pins,refs,calls,fetch
    def test_09_new_four_proofs_and_only_verified_handoff_using_real_manifest_crypto(self):
        ident,raws,pins,refs,calls,fetch=self.setup_proofs()
        with self.local(),patch.multiple(self.ap,PINS=pins,REFS=refs),patch.object(self.ap,"get_manifest",side_effect=fetch),patch.object(self.ap,"mediator_config") as mediator,patch.object(d,"bundle_check"),patch.object(self.ap,"verify_bundle"):
            d.EVIDENCE.mkdir();wf=d.proof_workflow(self.ap,self.aq,ident,b"UNIT_HISTORIC",{"checkedAt":time.time(),"token":TOKEN})
            wf.acquire(TOKEN);wf.verify_proofs()
            invoked=[]
            def run(*args):invoked.append(True);return {"exitCode":0,"outcome":"COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED"}
            wf.handoff(self.root,True,run);self.assertEqual(invoked,[True]);self.assertEqual(calls,list(pins))
            with self.assertRaises(Exception):wf.handoff(self.root,True,run)
            self.assertEqual(invoked,[True]);self.assertEqual(wf.summary["scope"],d.SCOPE)
            self.assertNotIn(TOKEN,"".join(p.read_text() for p in d.EVIDENCE.rglob("*.json")))
            self.assertTrue(mediator.called)
    def test_10_partial_network_ambiguity_stops_later_gets_and_handoff(self):
        ident,raws,pins,refs,calls,fetch=self.setup_proofs(bad="gateway")
        with self.local(),patch.multiple(self.ap,PINS=pins,REFS=refs),patch.object(self.ap,"get_manifest",side_effect=fetch),patch.object(self.ap,"mediator_config"):
            d.EVIDENCE.mkdir();wf=d.proof_workflow(self.ap,self.aq,ident,b"UNIT",{"checkedAt":time.time()})
            with self.assertRaises(Exception):wf.acquire(TOKEN)
            self.assertEqual(calls,["mediator","gateway"]);self.assertEqual(wf.summary["handoff"]["status"],"NOT_ATTEMPTED")
            with self.assertRaises(Exception):wf.verify_proofs()
            self.assertEqual(wf.summary["roles"]["gateway"]["status"],"FAILED")
    def test_11_proof_tamper_or_elapsed_token_never_reaches_runtime(self):
        ident,raws,pins,refs,calls,fetch=self.setup_proofs()
        with self.local(),patch.multiple(self.ap,PINS=pins,REFS=refs),patch.object(self.ap,"get_manifest",side_effect=fetch),patch.object(self.ap,"mediator_config"):
            d.EVIDENCE.mkdir();wf=d.proof_workflow(self.ap,self.aq,ident,b"UNIT",{"checkedAt":time.time()-140})
            with self.assertRaisesRegex(d.Stop,"WINDOW"):wf.acquire(TOKEN)
            self.assertEqual(calls,[])
        with self.assertRaises(Exception):ident.manifest_config(raws["mediator"]+b" ",refs["mediator"])
    def test_12_new_runtime_is_exact_namespace_label_and_replay_barrier_delta(self):
        original=(BASE/"scripts/step05_h2aq_corrected_runtime_once_20261129.py").read_text()
        actual=(BASE/d.RUNTIME_PATH).read_text()
        expected=original.replace("H2AQ","H2AT").replace("h2aq","h2at").replace('"oldx.h2am.attempt="','"oldx.h2at.runtime.attempt="').replace('"oldx.h2am.role="','"oldx.h2at.runtime.role="')
        start=actual.index("    # Preserve all old acquisition/runtime namespaces")
        end=actual.index('    fail(not args.allow_one_mediator_manifest_get',start)
        normalized=actual[:start]+actual[end:]
        self.assertEqual(normalized,expected+"\n" if False else expected[:expected.index('    fail(not args.allow_one_mediator_manifest_get')]+ "\n"+expected[expected.index('    fail(not args.allow_one_mediator_manifest_get'):])
        self.assertIn('"--label","oldx.h2at.runtime.attempt="',actual);self.assertIn('labels.get("oldx.h2at.runtime.attempt")',actual)
        self.assertIn('fail(role in ("gateway","backend","reader"),"MEDIATOR_RESCAN_FORBIDDEN")',actual)
    def test_13_sdk_free_reader_real_frozen_guard_rejects_socket_and_writes_without_sdk(self):
        # New H2AT pipe path audit check. No real socket or private DB is opened.
        code="import sys,importlib.util,json,os; s=importlib.util.spec_from_file_location('d',sys.argv[1]);d=importlib.util.module_from_spec(s);s.loader.exec_module(d);b,r,ar,h,aq,ap=d.libraries();o=ar.Observation(lambda p:None);ar.install_observer(h,o)\ntry:sys.audit('socket.__new__','UNIT_NO_ARGS')\nexcept h.Stop:pass\nos.write(1,json.dumps({'denied':o.first=='socket.__new__','sdk':any(n.startswith('googlecloudsdk') for n in sys.modules)}).encode());os._exit(0)"
        out=subprocess.run([sys.executable,"-I","-B","-c",code,str(Path(d.__file__))],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
        self.assertEqual(out.returncode,0,out.stderr.decode());self.assertEqual(json.loads(out.stdout),{"denied":True,"sdk":False})
    def test_14_actual_as_checksum_scope_and_consumed_attempt_required(self):
        fake=types.SimpleNamespace(EVIDENCE=self.root/"as",MARKER=self.root/"as-parent",CHILD_MARKER=self.root/"as-child",
            SCOPE=self.reader.SCOPE,packet=self.reader.packet,HELPER_BLOB=self.reader.HELPER_BLOB,GUARD_BLOB=self.reader.GUARD_BLOB,
            AR_RECEIPT_SHA=self.reader.AR_RECEIPT_SHA,SDK_SOURCE=self.reader.SDK_SOURCE,__file__=self.reader.__file__,prior=lambda ar:None)
        fake.EVIDENCE.mkdir();raw=b'{}';(fake.EVIDENCE/"receipt.json").write_bytes(raw)
        ar=types.SimpleNamespace(prior_state=lambda:None,private_read=lambda p:Path(p).read_bytes())
        with patch.object(d,"AS_RECEIPT_SHA",d.sha(raw)),self.assertRaisesRegex(d.Stop,"AS_RESULT"):d.history(fake,ar,self.aq)
    def test_15_full_orchestrator_auth_failure_preserves_receipt_and_never_reads_token(self):
        ar=types.SimpleNamespace(write_new=self.ar.write_new,private_read=self.ap.private_read)
        helper=types.SimpleNamespace()
        rt=types.SimpleNamespace(history=lambda:(b"UNIT",{},{}),owner_scope=lambda:None,old=types.SimpleNamespace(proposal_check=lambda b:None),
            REFS=self.ap.REFS,private_dir=lambda p:None,DB=self.root,GRYPE=self.root/"grype")
        bundle=self.root/"bundle";p=bundle/"deployment/four-role/h2aj-four-immutable-images-pinned-proposal.json";p.parent.mkdir(parents=True);p.write_text("{}");p.chmod(0o600)
        with self.local(),patch("platform.system",return_value="Linux"),patch("platform.release",return_value="microsoft"),patch.object(d,"libraries",return_value=(BASE,self.reader,ar,helper,self.aq,self.ap)),patch.object(d,"config_scope",return_value={}),patch.object(d,"sdk_contract",return_value=Path("/unit/python")),patch.object(d,"history",return_value={}),patch.object(d,"prepare",return_value=(bundle,rt,None)),patch.object(d,"preauth_user_metadata"),patch.object(self.aq,"prior_ap",return_value={}),patch.object(d,"native"),patch.object(d.shutil,"which",return_value="/unit/docker"),patch.object(d,"verify_sources"),patch.object(d,"bundle_check"),patch.object(d,"unchanged"),patch.object(d,"supported_auth",side_effect=d.Stop("H2AT_AUTH_FAILED_OR_INTERACTIVE_REAUTH_REQUIRED")) as auth,patch.object(d,"read_token",side_effect=AssertionError("NO_READER")),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(d.execute(),2);auth.assert_called_once()
            self.assertTrue(d.AUTH_MARKER.exists());self.assertFalse(d.PROOF_MARKER.exists())
            report=(d.EVIDENCE/"summary.json").read_text();self.assertIn("REAUTH_REQUIRED",report);self.assertNotIn(TOKEN,report+out.getvalue())
            with self.assertRaises(d.Stop):d.execute()
            self.assertEqual(auth.call_count,1)

    def child_synthetic(self,expiry):
        config=self.root/"cache";config.mkdir();now=datetime.datetime.now(datetime.timezone.utc)
        user={"type":"authorized_user","client_id":"UNIT_CLIENT","client_secret":"UNIT_SECRET","refresh_token":"UNIT_REFRESH",
            "revoke_uri":"UNIT","scopes":["https://www.googleapis.com/auth/cloud-platform"],
            "token_uri":"https://oauth2.googleapis.com/token","universe_domain":"googleapis.com"}
        db=sqlite3.connect(config/"credentials.db");db.execute("CREATE TABLE credentials(account_id TEXT PRIMARY KEY,value BLOB)")
        db.execute("INSERT INTO credentials VALUES(?,?)",("UNIT_OWNER",json.dumps(user)));db.commit();db.close()
        db=sqlite3.connect(config/"access_tokens.db");db.execute("CREATE TABLE access_tokens(account_id TEXT PRIMARY KEY,access_token TEXT,token_expiry TIMESTAMP,rapt_token TEXT,id_token TEXT,regional_access_boundary TEXT,regional_access_boundary_expiry TIMESTAMP)")
        db.execute("INSERT INTO access_tokens VALUES(?,?,?,?,?,?,?)",("UNIT_OWNER",TOKEN,(now+datetime.timedelta(seconds=expiry)).replace(tzinfo=None).isoformat(" "),None,None,None,None));db.commit();db.close()
        for f in config.iterdir():f.chmod(0o600)
        helper=types.SimpleNamespace(CONFIG=config,OWNER="UNIT_OWNER")
        # Run actual new child orchestration with real SDK-free SQLite validator.
        # Guard registration is isolated in separate real-CPython test13; never install an irreversible hook in unittest parent.
        ar=types.SimpleNamespace(private_read=self.ap.private_read,write_new=self.ar.write_new,
            Observation=self.ar.Observation,install_observer=lambda h,o:None)
        rd,wr=os.pipe();attempt="a"*32
        try:
            with self.local(),patch.object(d,"libraries",return_value=(BASE,self.reader,ar,helper,self.aq,self.ap)),patch.object(d,"config_scope"),patch.object(d,"sdk_contract"),patch.object(self.reader,"source_contract"):
                d.EVIDENCE.mkdir()
                ar.write_new(d.AUTH_MARKER,{"scope":d.AUTH_SCOPE,"attempt":attempt,"sourceSha256":d.sha(Path(d.__file__).read_bytes()),
                    "approvals":["SUPPORTED_USER_AUTH","FOUR_PINNED_GETS","CONDITIONAL_OFF_RUNTIME"]})
                ar.write_new(d.EVIDENCE/"auth-result.json",{"scope":d.AUTH_SCOPE,"attempt":attempt,"status":"SDK_RETURNED_REQUIRES_GUARDED_VALIDATION"})
                before={p.name:d.sha(p.read_bytes()) for p in config.iterdir()}
                result=d.reader_child(wr,attempt);os.close(wr);wr=None;raw=os.read(rd,8193)
                self.assertEqual(before,{p.name:d.sha(p.read_bytes()) for p in config.iterdir()})
                disk="".join(f.read_text() for f in self.root.rglob("*.json"))+d.AUTH_MARKER.read_text()+d.CHILD_MARKER.read_text()
                self.assertNotIn(TOKEN,disk)
                with self.assertRaises(Exception):d.reader_child(rd,attempt) # consumed child claim cannot be reset
                return result,raw
        finally:
            os.close(rd)
            if wr is not None:os.close(wr)
    def test_16_after_supported_auth_new_reader_validates_fresh_user_in_ram_only(self):
        result,raw=self.child_synthetic(600)
        self.assertEqual(result,0);self.assertEqual(d.packet(raw)["token"],TOKEN)
        self.assertFalse(any(n.startswith("googlecloudsdk") for n in sys.modules))
    def test_17_after_supported_auth_expired_cache_stops_before_manifest_and_never_sends_token(self):
        result,raw=self.child_synthetic(-30)
        self.assertEqual(result,2);self.assertNotIn(TOKEN.encode(),raw)
        with self.assertRaisesRegex(d.Stop,"CACHE_EXPIRED_OR_INSUFFICIENT"):d.packet(raw)

    def test_18_preauth_metadata_requires_user_owner_without_touching_expired_token_database(self):
        config=self.root/"preauth";config.mkdir()
        user={"type":"authorized_user","client_id":"UNIT_CLIENT","client_secret":"UNIT_SECRET","refresh_token":"UNIT_REFRESH",
            "revoke_uri":"UNIT","scopes":["https://www.googleapis.com/auth/cloud-platform"],
            "token_uri":"https://oauth2.googleapis.com/token","universe_domain":"googleapis.com"}
        db=sqlite3.connect(config/"credentials.db");db.execute("CREATE TABLE credentials(account_id TEXT PRIMARY KEY,value BLOB)")
        db.execute("INSERT INTO credentials VALUES(?,?)",("UNIT_OWNER",json.dumps(user)));db.commit();db.close()
        (config/"credentials.db").chmod(0o600);helper=types.SimpleNamespace(CONFIG=config,OWNER="UNIT_OWNER")
        d.preauth_user_metadata(self.reader,helper)
        self.assertFalse((config/"access_tokens.db").exists())
        user["type"]="service_account";db=sqlite3.connect(config/"credentials.db");db.execute("UPDATE credentials SET value=?",(json.dumps(user),));db.commit();db.close()
        with self.assertRaises(self.reader.Stop):d.preauth_user_metadata(self.reader,helper)
        with self.assertRaises(self.reader.Stop):d.preauth_user_metadata(self.reader,types.SimpleNamespace(CONFIG=config,OWNER="UNIT_OTHER"))

    def test_19_runtime_launch_is_new_source_tokenless_no_optional_get_and_does_not_trust_exit_zero_alone(self):
        proc=Mock();proc.poll.return_value=1;proc.returncode=1;proc.wait.return_value=1
        with patch.object(d,"bundle_check") as verified,patch.object(d.subprocess,"Popen",return_value=proc) as pop:
            value=d.invoke_new_runtime(self.ap,self.root/"bundle",self.root/"proofs",self.root)
            self.assertEqual(value["status"],"STOP");verified.assert_called_once()
            command=pop.call_args.args[0];env=pop.call_args.kwargs["env"]
            self.assertTrue(command[2].endswith("step05_h2at_recovery_runtime_once_20261129.py"))
            self.assertFalse(any("oauth-token" in x or "allow-one" in x for x in command))
            self.assertFalse(any("CLOUDSDK" in k or "TOKEN" in k for k in env))
            self.assertNotIn(TOKEN,json.dumps([command,env,value]))
            self.assertEqual(value["outcome"],"UNKNOWN")

    def test_20_valid_token_packet_requires_successful_reader_exit_without_live_child(self):
        proc=Mock();proc.wait.return_value=1;proc.poll.return_value=1
        def spawn(*args,**kw):
            os.write(kw["pass_fds"][0],json.dumps({"protocol":"H2AT_TOKEN_V1","token":TOKEN,"checkedAt":time.time()}).encode())
            return proc
        with patch.object(d,"native",return_value=Path("/unit/python")),patch.object(d.subprocess,"Popen",side_effect=spawn) as pop:
            with self.assertRaisesRegex(d.Stop,"EXIT_NOT_SUCCESS"):d.read_token("a"*32)
            self.assertEqual(pop.call_count,1)
        proc.wait.return_value=0
        with patch.object(d,"native",return_value=Path("/unit/python")),patch.object(d.subprocess,"Popen",side_effect=spawn):
            self.assertEqual(d.read_token("b"*32)["token"],TOKEN)
if __name__=="__main__":unittest.main()
