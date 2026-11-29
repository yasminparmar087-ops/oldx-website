"""NEW H2AR offline tests; SDK/credential/network operations are doubles."""
import contextlib,datetime,hashlib,importlib.util,io,json,os,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2ar_sdk_first_denied_event_once_20261129 as d
class Opaque:
    def __str__(self):raise AssertionError("ARGUMENT_MUST_NOT_BE_FORMATTED")
    def __repr__(self):raise AssertionError("ARGUMENT_MUST_NOT_BE_REPR")
class H2AR(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.helper=d.load_helper()
    def tearDown(self):self.tmp.cleanup()
    def frozen_hook(self):
        hooks=[]
        with patch.object(sys,"addaudithook",side_effect=hooks.append),patch.object(self.helper.sqlite3,"connect"):
            self.helper.sandbox(self.root)
        self.assertEqual(len(hooks),1);return hooks[0]
    def test_01_default_off_no_sdk_source_or_parent_access(self):
        with patch.object(d,"parent",side_effect=AssertionError("NO_DIAGNOSTIC")):
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(d.cli([]),0)
        self.assertEqual(out.getvalue(),"H2AR=OFF_NEW_DIAGNOSTIC_OWNER_APPROVAL_REQUIRED\n")
    def test_02_first_event_only_and_same_original_denial_no_args_or_exception_capture(self):
        packets=[];ob=d.Observation(packets.append);error=self.helper.Stop("SECRET_PRIVATE_EXCEPTION")
        def original(event,args):raise error
        hook=ob.wrap(original,self.helper.Stop)
        with self.assertRaises(self.helper.Stop) as caught:hook("socket.__new__",(Opaque(),))
        self.assertIs(caught.exception,error)
        with self.assertRaises(self.helper.Stop):hook("os.mkdir",(Opaque(),))
        self.assertEqual(packets,[d.packet("DENIED","socket.__new__")])
        self.assertEqual(ob.first,"socket.__new__")
        self.assertNotIn("SECRET",json.dumps(packets));self.assertNotIn("args",ob.__dict__)
    def test_03_unknown_event_never_echoed_even_if_it_contains_private_data(self):
        packets=[];ob=d.Observation(packets.append)
        def original(event,args):raise self.helper.Stop("SECRET")
        hook=ob.wrap(original,self.helper.Stop)
        with self.assertRaises(self.helper.Stop):hook("SDK_PRIVATE_PATH_AND_TOKEN",(Opaque(),))
        self.assertEqual(packets,[d.packet("DENIED",d.UNKNOWN)])
        self.assertNotIn("SDK_PRIVATE",json.dumps(packets))
    def test_04_output_failure_cannot_replace_or_allow_original_denial(self):
        original_error=self.helper.Stop("DO_NOT_EMIT")
        def original(event,args):raise original_error
        def publish(value):raise OSError("PRIVATE_IPC_DETAILS")
        ob=d.Observation(publish)
        with self.assertRaises(self.helper.Stop) as caught:ob.wrap(original,self.helper.Stop)("os.mkdir",(Opaque(),))
        self.assertIs(caught.exception,original_error)
    def test_05_frozen_guard_policy_still_denies_network_process_mutation_and_sqlite(self):
        cases=(("socket.connect",(Opaque(),)),("subprocess.Popen",(Opaque(),)),
            ("os.mkdir",(Opaque(),)),("open",(Opaque(),"w",os.O_WRONLY)),
            ("sqlite3.connect",("file:UNIT_PRIVATE?mode=rw",)))
        for event,args in cases:
            packets=[];ob=d.Observation(packets.append);hook=ob.wrap(self.frozen_hook(),self.helper.Stop);proceeded=False
            try:hook(event,args);proceeded=True
            except self.helper.Stop:pass
            self.assertFalse(proceeded)
            self.assertEqual(packets,[d.packet("DENIED",event)])
    def test_06_readonly_sqlite_policy_not_broadened_by_output_label_allowlist(self):
        packets=[];ob=d.Observation(packets.append);hook=ob.wrap(self.frozen_hook(),self.helper.Stop)
        allowed=(self.root/"credentials.db").as_uri()+"?mode=ro&immutable=1"
        hook("sqlite3.connect",(allowed,))
        self.assertFalse(packets)
        with self.assertRaises(self.helper.Stop):hook("sqlite3.connect",(allowed.replace("mode=ro","mode=rw"),))
        self.assertEqual(packets,[d.packet("DENIED","sqlite3.connect")])
    def test_07_canary_detects_suppressed_registration_before_sdk_load(self):
        with patch.object(sys,"addaudithook",return_value=None):
            ob=d.Observation(lambda value:None)
            with self.assertRaises(d.Stop):d.install_observer(self.helper,ob)
        self.assertFalse(ob.registered)
    def test_08_registration_api_restored_and_existing_guard_never_disabled(self):
        before=sys.addaudithook;installed=[]
        def sandbox(config):sys.addaudithook(lambda event,args:None)
        fake=types.SimpleNamespace(sandbox=sandbox,CONFIG=self.root,Stop=self.helper.Stop)
        def audit(event,*args):
            for hook in installed:hook(event,args)
        with patch.object(sys,"addaudithook",side_effect=installed.append) as add,patch.object(sys,"audit",side_effect=audit):
            ob=d.Observation(lambda value:None);d.install_observer(fake,ob)
            self.assertTrue(ob.registered);self.assertIs(sys.addaudithook,add)
        self.assertIs(sys.addaudithook,before)
    def test_09_sdk_double_has_one_no_refresh_user_load_and_does_not_emit_token(self):
        token="UNIT_TOKEN_VALUE_"+"x"*70
        class User:pass
        cred=User();cred.token=token;cred.expiry=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=600)
        calls=[]
        def load(**kwargs):calls.append(kwargs);return cred
        sdk=types.ModuleType("googlecloudsdk.core.credentials");sdk.store=types.SimpleNamespace(Load=load)
        google=types.ModuleType("google.oauth2.credentials");google.Credentials=User
        ob=d.Observation(lambda value:self.fail("NO_DENIAL_EXPECTED"));ob.registered=True
        with patch.dict(sys.modules,{"googlecloudsdk.core.credentials":sdk,"google.oauth2.credentials":google}),patch.object(d,"install_observer"):
            result=d.sdk_probe(types.SimpleNamespace(OWNER="UNIT_OWNER"),ob)
        self.assertEqual(result,"NO_DENIAL_CACHE_VALID")
        self.assertEqual(calls,[{"account":"UNIT_OWNER","prevent_refresh":True,"allow_account_impersonation":False}])
        self.assertNotIn(token,result)
    def test_10_missing_stale_user_and_expiry_fail_with_fixed_labels_only(self):
        now=datetime.datetime.now(datetime.timezone.utc);c=types.SimpleNamespace(token="t"*50,expiry=now+datetime.timedelta(seconds=600))
        self.assertEqual(d.cache_state(c,False,now),"STOP_USER_REQUIRED")
        c.token=None;self.assertEqual(d.cache_state(c,True,now),"STOP_CACHE_MISSING")
        c.token="t"*50;c.expiry=None;self.assertEqual(d.cache_state(c,True,now),"STOP_EXPIRY_MISSING")
        c.expiry=now-datetime.timedelta(seconds=1);self.assertEqual(d.cache_state(c,True,now),"STOP_CACHE_EXPIRED")
    def test_11_decoder_rejects_private_labels_fields_duplicates_and_raw_payloads(self):
        secret="TOKEN_AND_PRIVATE_PATH"
        for raw in (secret.encode(),json.dumps({**d.packet("DENIED","open"),"args":secret}).encode(),
            json.dumps({"protocol":"H2AR_V1","result":"DENIED","firstDeniedEvent":secret}).encode(),
            b'{"protocol":"H2AR_V1","protocol":"H2AR_V1","result":"DENIED","firstDeniedEvent":"open"}',
            b"x"*1025):
            out=d.decode(raw)
            self.assertEqual(out,d.packet("UNTRUSTED_IPC_STOP",d.UNKNOWN));self.assertNotIn(secret,json.dumps(out))
    def test_12_native_child_is_mocked_raw_stdio_discarded_and_no_retry(self):
        captured=[];kills=[]
        class Child:
            def poll(self):return None
            def kill(self):kills.append(True)
            def wait(self,timeout):return -9
        def popen(argv,**kwargs):
            captured.append((argv,kwargs));os.write(kwargs["pass_fds"][0],json.dumps(d.packet("DENIED","os.mkdir")).encode());return Child()
        value,exit_code=d.run_child(Path("UNIT_NATIVE"),"a"*32,popen=popen,wait_ready=lambda *a:([a[0][0]],[],[]))
        self.assertEqual(value,d.packet("DENIED","os.mkdir"));self.assertEqual(exit_code,-9)
        self.assertEqual(len(captured),1);self.assertEqual(kills,[True])
        self.assertEqual(captured[0][1]["stdout"],subprocess.DEVNULL)
        self.assertEqual(captured[0][1]["stderr"],subprocess.DEVNULL)
        self.assertNotIn("auth",str(captured[0][0]))
    def test_13_timeout_returns_unknown_and_stops_only_own_child_once(self):
        calls=[];kills=[]
        class Child:
            def poll(self):return None
            def kill(self):kills.append(True)
            def wait(self,timeout):return -9
        def popen(*args,**kw):calls.append(True);return Child()
        value,_=d.run_child(Path("UNIT_NATIVE"),"a"*32,popen=popen,wait_ready=lambda *a:([],[],[]))
        self.assertEqual(value,d.packet("DIAGNOSTIC_TIMEOUT_UNKNOWN",d.UNKNOWN))
        self.assertEqual(calls,[True]);self.assertEqual(kills,[True])
    def test_14_prior_exact_sdk_deny_receipt_required_without_old_marker_changes(self):
        prior=self.root/"prior";prior.mkdir(mode=0o700)
        data={"scope":"oldx.h2aq.four-proofs.corrected-runtime.v1","outcome":"STOP_NO_AUTOMATIC_RETRY",
            "failureCode":"OWNER_TOKEN_SDK_NETWORK_OR_MUTATION_FORBIDDEN","roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
        raw=json.dumps(data).encode();d.write_new(prior/"summary.json",data);saved=(prior/"summary.json").read_bytes()
        with patch.multiple(d,ROOT=self.root,PRIOR=prior,PRIOR_SHA=d.sha(saved)):
            self.assertEqual(d.prior_state(),d.sha(saved));self.assertEqual((prior/"summary.json").read_bytes(),saved)
            old=self.root/d.OLD_NAMES[0];d.write_new(old,{"unit":"CONSUMED"})
            with self.assertRaises(d.Stop):d.prior_state()
            self.assertEqual(json.loads(old.read_bytes()),{"unit":"CONSUMED"})
    def test_15_parent_names_only_receipt_unique_marker_and_no_private_output(self):
        sdk=self.root/"sdk";native=sdk/"platform/bundledpythonunix/bin/python3";native.parent.mkdir(parents=True)
        native.write_bytes(bytes([127])+b"ELF");native.chmod(0o700)
        config=self.root/"config";(config/"configurations").mkdir(parents=True);config.chmod(0o700)
        d.write_new(config/"active_config","unused") # Replace with raw expected config bytes.
        (config/"active_config").write_bytes(b"default");(config/"active_config").chmod(0o600)
        p=config/"configurations/config_default";p.write_text("[core]\naccount=UNIT_OWNER\nproject=oldx-staging\n");p.chmod(0o600)
        helper=types.SimpleNamespace(SDK=sdk,CONFIG=config,OWNER="UNIT_OWNER")
        mark=self.root/"parent-marker";childmark=self.root/"child-marker";evidence=self.root/"evidence";calls=[]
        def run(native,attempt):
            self.assertTrue(mark.exists());calls.append(True);return d.packet("DENIED","socket.__new__"),-9
        with patch.multiple(d,ROOT=self.root,MARKER=mark,CHILD_MARKER=childmark,EVIDENCE=evidence),patch("platform.system",return_value="Linux"),patch("platform.release",return_value="microsoft"),patch.object(d,"load_helper",return_value=helper),patch.object(d,"prior_state",return_value=d.PRIOR_SHA),patch.object(d,"run_child",side_effect=run),contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(d.cli(["--owner-approved-h2ar-sdk-audit-name-once"]),0)
            before=mark.read_bytes()
            with self.assertRaises(d.Stop):d.cli(["--owner-approved-h2ar-sdk-audit-name-once"])
        self.assertEqual(mark.read_bytes(),before);self.assertEqual(calls,[True])
        report=(evidence/"receipt.json").read_bytes()
        for private in (str(self.root),"UNIT_OWNER","config_default"):
            self.assertNotIn(private,output.getvalue()+report.decode()+before.decode())
        self.assertEqual((mark.stat().st_mode&0o777,evidence.stat().st_mode&0o777),(0o600,0o700))
    def test_16_real_cpython_registration_and_synthetic_audit_only_no_sdk(self):
        # A separate ordinary Python process tests CPython hook mechanics only.
        # sys.audit emits an event; it does NOT call mkdir or import/run the SDK.
        code="import importlib.util,sys,os,json; p=sys.argv[1]; s=importlib.util.spec_from_file_location('diag',p); d=importlib.util.module_from_spec(s);s.loader.exec_module(d);h=d.load_helper(); packets=[];o=d.Observation(packets.append);d.install_observer(h,o)\ntry:sys.audit('os.mkdir','UNIT_PRIVATE_ARGUMENT',448,-1)\nexcept h.Stop:pass\nos.write(1,json.dumps(packets[0]).encode());os._exit(0)"
        result=subprocess.run([sys.executable,"-I","-B","-c",code,str(BASE/"scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py")],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),d.packet("DENIED","os.mkdir"))
        self.assertNotIn(b"UNIT_PRIVATE_ARGUMENT",result.stdout+result.stderr)

    def test_17_unpatched_prior_hash_format_and_no_private_argument_echo(self):
        self.assertEqual(d.PRIOR_SHA,"838b3e8622d8dc4117ab8232733d7fe5601d0e60e3cec74bcb9ff8d34dc75590")
        self.assertEqual(len(d.PRIOR_SHA),64);self.assertEqual(len(d.HELPER_BLOB),40)
        with patch.object(d,"PRIOR_SHA","a"*66),patch.object(d,"private_read",side_effect=AssertionError("NO_FILE_IO")):
            with self.assertRaises(d.Stop):d.prior_state()
        secret="UNIT_TOKEN_AND_PRIVATE_ARGUMENT"
        with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(d.Stop):d.cli(["--"+secret])
        self.assertEqual(out.getvalue()+err.getvalue(),"")
    def test_18_exact_default_off_entrypoint_no_sdk_and_no_false_stop(self):
        result=subprocess.run([sys.executable,"-I","-B",str(BASE/"scripts/step05_h2ar_sdk_first_denied_event_once_20261129.py")],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout,b"H2AR=OFF_NEW_DIAGNOSTIC_OWNER_APPROVAL_REQUIRED\n")
        self.assertEqual(result.stderr,b"")
if __name__=="__main__":unittest.main()
