"""NEW H2AU real preflight/import/history fixtures. No SDK, credentials, Cloud or Docker execution."""
import base64,configparser,contextlib,hashlib,io,json,os,shutil,sqlite3,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2au_owner_auth_proofs_off_once_20261129 as d
FLAGS=["--owner-approved-h2au-user-auth-cache-write-once","--owner-approved-h2au-four-pinned-gets-once","--owner-approved-h2au-conditional-off-runtime-once"]
class H2AU(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.stack=contextlib.ExitStack()
        self.base,self.reader,self.ar,self.helper,self.aq,self.ap=d.libraries()
    def tearDown(self):self.stack.close();self.tmp.cleanup()
    def route(self,obj,**values):self.stack.enter_context(patch.multiple(obj,**values))
    def write(self,p,value):
        p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        p.write_bytes(value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
        p.chmod(0o600);return p
    def local(self):
        self.route(d,ROOT=self.root,EVIDENCE=self.root/"new-au",PREFLIGHT_MARKER=self.root/"au-pre",
            AUTH_MARKER=self.root/"au-auth",CHILD_MARKER=self.root/"au-reader",PROOF_MARKER=self.root/"au-proof",AT_EVIDENCE=self.root/"old-at")
    def fixture(self):
        self.local();d.EVIDENCE.mkdir(mode=0o700)
        # REAL source copy/hash/import. No prepare/history/unchanged/native mock.
        bundle,rt,identity=d.prepare(self.ap,BASE);old=rt.old
        config=self.root/"config";(config/"configurations").mkdir(parents=True,mode=0o700);config.chmod(0o700)
        self.write(config/"active_config",b"default")
        self.write(config/"configurations/config_default",b"[core]\naccount=UNIT_OWNER\nproject=oldx-staging\n")
        self.route(rt,ROOT=self.root,AM_EVIDENCE=self.root/"am-evidence",AM_GLOBAL=self.root/"am-global",
            AN_MARKER=self.root/"an-marker",OWNER_CONFIG=config,OWNER="UNIT_OWNER",
            DB=self.root/"grype-db",GRYPE=self.root/"bin/grype")
        rt.AM_EVIDENCE.mkdir(mode=0o700);rt.AM_GLOBAL.mkdir(mode=0o700);rt.DB.mkdir(mode=0o700)
        # Fixture paths only. Frozen four image refs and proposal remain production pins.
        self.route(old,H2AJ=self.root/"aj",H2AK=self.root/"ak",MARKER=self.root/"am-marker",HISTORIC=self.root/"historic.json")
        rows=["RESULT=PASS_FOUR_NEW_PRIVATE_OFF_IMAGES"]+["ROLE="+r+" REGISTRY_INDEX=sha256:"+"0"*64+" AMD64_CHILD=sha256:"+p[1] for r,p in old.PINS.items()]
        self.write(old.H2AJ,("\n".join(rows)+"\n").encode())
        self.write(old.H2AK,b"RESULT=STOP_PARTIAL_LOCAL_READ_ONLY_ACCEPTANCE\nROLE=mediator ABOUT_TO_CHECK\n")
        support=sys.modules["step05_h2am_acceptance_support"]
        matches=[{"vulnerability":{"id":"UNIT-"+str(i)+"-"+severity,"severity":severity}}
                 for severity,count in support.HISTORIC_COUNTS.items() for i in range(count)]
        report={"source":{"type":"image","target":{"userInput":old.REFS["mediator"],"imageID":"sha256:"+"c"*64,
            "config":base64.b64encode(b"UNIT_CONFIG_"+b"x"*32372).decode()}},"matches":matches}
        raw=(json.dumps(report)+"\n").encode();self.write(old.HISTORIC,raw)
        # Explicit synthetic SHA pins, NOT production evidence or a hash bypass.
        self.route(old,HISTORIC_RAW_SHA256=d.sha(raw))
        old.prerequisites.__defaults__=(self.root,old.H2AJ,old.H2AK,old.HISTORIC)
        self.stack.callback(setattr,old.prerequisites,"__defaults__",(Path("/root"),Path("/root/.oldx-step05-h2aj-four-off-builds-corrected-context-once-20261128"),Path("/root/.oldx-step05-h2ak-four-pinned-image-acceptance-once-20261128"),Path("/root/oldx-h2ak-images-20261128T160610Z-42e006/mediator-grype.json")))
        summary={"scope":old.SCOPE,"planDigest":old.plan_digest(),"outcome":"STOP_PARTIAL_NO_AUTOMATIC_RETRY",
                 "failure":{"code":"MEDIATOR_HISTORIC_LOCAL_CONFIG_MISMATCH"},"roles":{"mediator":{"stage":"IMAGE_BINDING"}}}
        p=self.write(rt.AM_EVIDENCE/"summary.json",summary);self.route(rt,AM_SUMMARY_SHA=d.sha(p.read_bytes()))
        attempt="a"*32
        self.write(old.MARKER,{"started":True,"scope":old.plan_digest(),"attempt":attempt})
        scan={"status":"COMPLETE","rawSha256":d.sha(raw),"ref":old.REFS["mediator"],"imageId":"sha256:"+"c"*64,
              "scope":old.SCOPE,"role":"mediator","attempt":attempt,"evidence":str(rt.AM_EVIDENCE),"rawFile":"imported.json"}
        self.write(rt.AM_EVIDENCE/"mediator-scan.json",scan);self.write(rt.AM_GLOBAL/(old.PINS["mediator"][1]+"-scan.json"),scan)
        self.write(rt.AM_EVIDENCE/"imported.json",raw)
        rows=["ATTEMPT_CONSUMED=TRUE","SOURCE=8f5df51075d6cc42f0d32ad0c730b14611c03f87","ALL_FOUR_CHILDREN_VERIFIED"]
        for role in ("gateway","backend","reader"):rows += ["ROLE="+role+" PULL_ATTEMPT_STARTED","ROLE="+role+" VERIFIED_IMAGE_ID=sha256:"+"1"*64]
        self.write(rt.AN_MARKER,("\n".join(rows)+"\n").encode())
        self.route(self.aq,OLD_AP_EVIDENCE=self.root/"old-ap")
        self.write(self.aq.OLD_AP_EVIDENCE/"summary.json",{"scope":self.ap.SCOPE,"roles":{},"handoff":{"status":"NOT_ATTEMPTED"},
            "outcome":"STOP_NO_AUTOMATIC_RETRY","failureCode":"PRIOR_H2AM_SUMMARY_SHA_DRIFT","security":"HOLD","production":"OFF_NO_GO"})
        bin=self.root/"bin";bin.mkdir()
        for name in ("docker","grype"):p=bin/name;p.write_bytes(b"\x7fELFUNIT_NEVER_EXECUTE");p.chmod(0o700)
        self.stack.enter_context(patch.dict(os.environ,{"PATH":str(bin)}))
        self.route(self.helper,CONFIG=config,OWNER="UNIT_OWNER")
        db=sqlite3.connect(config/"credentials.db");db.execute("CREATE TABLE credentials(account_id TEXT PRIMARY KEY,value BLOB)")
        user={"type":"authorized_user","client_id":"UNIT","client_secret":"UNIT","refresh_token":"UNIT","revoke_uri":"UNIT",
            "scopes":["https://www.googleapis.com/auth/cloud-platform"],"token_uri":"https://oauth2.googleapis.com/token","universe_domain":"googleapis.com"}
        db.execute("INSERT INTO credentials VALUES(?,?)",("UNIT_OWNER",json.dumps(user)));db.commit();db.close();(config/"credentials.db").chmod(0o600)
        # Fixture-only scopes with real read functions; never real SDK config/history.
        tiny=self.root/"history"
        for name in ("as-receipt","as-marker","as-child","ar-receipt","ar-marker","ar-child","aq-summary"):
            self.write(tiny/name,{"unit":True})
        rd=types.SimpleNamespace(EVIDENCE=tiny/"as-e",MARKER=tiny/"as-marker",CHILD_MARKER=tiny/"as-child")
        ar=types.SimpleNamespace(EVIDENCE=tiny/"ar-e",MARKER=tiny/"ar-marker",CHILD_MARKER=tiny/"ar-child",PRIOR=tiny/"aq-e",private_read=self.ar.private_read)
        # Pure fixture mapping passed to exact production snapshot-limit builder.
        snapshots={str(old.HISTORIC):d.sha(raw)}
        limits=d.snapshot_limits(rd,ar,self.helper,self.aq,rt)
        return bundle,rt,identity,raw,snapshots,limits
    def test_01_proven_old_8k_read_policy_cannot_recheck_real_sized_report(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture()
        self.assertGreater(len(raw),32372)
        # Exact frozen AR primitive used by old H2AT; no old entrypoint executed.
        with self.assertRaises(self.ar.Stop):self.ar.private_read(rt.old.HISTORIC)
        d.unchanged(self.ar,snapshots,limits)
        self.assertEqual((rt.old.HISTORIC).read_bytes(),raw)
    def test_02_real_bundle_import_and_all_core_preflight_stages_with_private_fixtures(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture()
        # Actual production orchestration after REAL prepare/import; fixture constants only.
        result=d.run_preflight(BASE,self.reader,self.ar,self.helper,self.aq,self.ap,snapshots,(bundle,rt,identity))
        _bundle,_rt,_identity,new_raw,historic,_snapshots,_limits=result
        self.assertEqual(historic["matches"],57);self.assertEqual(historic["severity"]["High"],18)
        self.assertEqual(new_raw,raw);self.assertFalse(d.AUTH_MARKER.exists());self.assertFalse((self.helper.CONFIG/"access_tokens.db").exists())
    def test_03_actual_missing_history_path_classified_without_any_private_exception_contents(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture();rt.old.H2AJ.unlink()
        with self.assertRaises(d.PreflightFailure) as ctx:d.step("RUNTIME_HISTORY",rt.history)
        self.assertEqual((ctx.exception.stage,ctx.exception.kind),("RUNTIME_HISTORY","FILE_MISSING"))
        self.assertNotIn(str(self.root),str(ctx.exception))
    def test_04_report_tamper_still_fails_crypto_and_undeclared_paths_cannot_broaden_read_limit(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture()
        (rt.old.HISTORIC).write_bytes(raw+b" ")
        with self.assertRaises(d.Stop):d.unchanged(self.ar,snapshots,limits)
        with self.assertRaisesRegex(d.Stop,"UNDECLARED"):d.unchanged(self.ar,{str(self.root/"unknown"):"0"*64},limits)
        self.assertEqual(limits[str(rt.old.HISTORIC)],64*1024*1024)
        self.assertEqual(limits[str(self.helper.CONFIG/"configurations/config_default")],16384)
    def test_05_safe_exception_enum_never_exposes_exception_messages_args_or_class_names(self):
        secret="UNIT_SECRET_PRIVATE_PATH_TOKEN"
        for exc,kind in ((FileNotFoundError(secret),"FILE_MISSING"),(PermissionError(secret),"PERMISSION_DENIED"),
            (ModuleNotFoundError(secret),"MODULE_MISSING"),(ImportError(secret),"IMPORT_FAILED"),
            (KeyError(secret),"KEY_MISSING"),(AttributeError(secret),"ATTRIBUTE_MISSING"),(TypeError(secret),"TYPE_MISMATCH"),
            (OSError(secret),"OS_ERROR"),(RuntimeError(secret),"UNCLASSIFIED"),(self.ar.Stop(secret),"POLICY_DENIED")):
            with self.assertRaises(d.PreflightFailure) as ctx:d.step("BUNDLE_AND_IMPORT",lambda exc=exc:(_ for _ in ()).throw(exc))
            self.assertEqual(ctx.exception.kind,kind);self.assertNotIn(secret,json.dumps(ctx.exception.__dict__)+str(ctx.exception))
    def test_06_new_entry_missing_dependency_records_safe_first_failure_and_no_auth_without_broad_mocks(self):
        self.local()
        runner=self.root/"missing-checkout/scripts/runner.py";runner.parent.mkdir(parents=True)
        runner.write_bytes(Path(d.__file__).read_bytes())
        self.route(d,__file__=str(runner))
        with patch("platform.system",return_value="Linux"),patch("platform.release",return_value="microsoft"),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(d.execute(),2)
        value=json.loads((d.EVIDENCE/"summary.json").read_bytes())
        self.assertEqual(value["failureStage"],"FROZEN_DEPENDENCY_IMPORT");self.assertEqual(value["failureType"],"FILE_MISSING")
        self.assertFalse(d.AUTH_MARKER.exists());self.assertFalse(d.CHILD_MARKER.exists());self.assertFalse(d.PROOF_MARKER.exists())
        self.assertTrue(d.PREFLIGHT_MARKER.exists())
        self.assertIn("H2AU_PREFLIGHT_STAGE=FROZEN_DEPENDENCY_IMPORT",out.getvalue())
        self.assertIn("H2AU_PREFLIGHT_FAILURE_TYPE=FILE_MISSING",out.getvalue())
        self.assertNotIn(str(self.root),json.dumps(value)+out.getvalue())
        with self.assertRaises(d.Stop):d.execute()
    def test_07_prior_at_exact_real_canonical_bytes_zero_stage_and_marker_barriers(self):
        self.local()
        value={"scope":"oldx.h2at.four-proofs.corrected-runtime.v1","phase":"PREFLIGHT","outcome":"STOP_NO_AUTOMATIC_RETRY",
            "failureCode":"H2AT_UNKNOWN_STOP","security":"HOLD","production":"OFF_NO_GO","roles":{},"handoff":{"status":"NOT_ATTEMPTED"}}
        p=self.write(d.AT_EVIDENCE/"summary.json",value)
        self.assertEqual(d.sha(p.read_bytes()),d.AT_SUMMARY_SHA)
        snapshot=d.prior_at(self.ar)
        for name in d.AT_NAMES:
            marker=self.root/name;self.write(marker,{"consumed":True})
            with self.assertRaises(d.Stop):d.prior_at(self.ar)
            self.assertEqual(json.loads(marker.read_bytes()),{"consumed":True});marker.unlink() # synthetic fixture ONLY
        p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaisesRegex(d.Stop,"SHA_DRIFT"):d.prior_at(self.ar)
    def test_08_default_off_and_old_source_pins_and_new_namespaces_unchanged(self):
        with patch.object(d,"execute",side_effect=AssertionError("NO_PREFLIGHT")),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(d.cli([]),0);self.assertEqual(d.cli(FLAGS[:2]),0)
        self.assertEqual(d.BLOBS["scripts/step05_h2at_owner_auth_four_proofs_off_once_20261129.py"],"3a3673063ab54f14311eccf2d17fc7e69ba0733f")
        self.assertEqual(d.BLOBS["scripts/step05_h2at_recovery_runtime_once_20261129.py"],"80c0544ce4a2ef835fea6f82b63ff654ed3c45be")
        self.assertEqual(d.AS_RECEIPT_SHA,"95dff1c8844ad758d8bc4b085f8ea91e6d7e1477ea447b2cfc45055eafaeeb56")
        self.assertNotEqual(d.EVIDENCE,d.AT_EVIDENCE);self.assertIn("h2au",str(d.PREFLIGHT_MARKER))

    def test_09_real_clean_python_runtime_dependency_import_failure_is_enum_only(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture()
        (bundle/"scripts/step05_h2ao_oci_identity.py").unlink() # synthetic NEW bundle only
        import subprocess
        child="import sys,os,json,importlib.util; s=importlib.util.spec_from_file_location('au',sys.argv[1]);d=importlib.util.module_from_spec(s);s.loader.exec_module(d);sys.path=[sys.argv[2]]+[p for p in sys.path if p.startswith(sys.base_prefix)]\ntry:d.step('BUNDLE_AND_IMPORT',lambda:d.load(d.Path(sys.argv[3]),'unit_runtime'))\nexcept d.PreflightFailure as e:os.write(1,json.dumps({'stage':e.stage,'kind':e.kind}).encode())"
        result=subprocess.run([sys.executable,"-I","-B","-c",child,str(Path(d.__file__)),str(bundle/"scripts"),str(bundle/d.RUNTIME_PATH)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
        self.assertEqual(result.returncode,0);self.assertEqual(json.loads(result.stdout),{"stage":"BUNDLE_AND_IMPORT","kind":"MODULE_MISSING"})
        self.assertNotIn(str(self.root).encode(),result.stdout)
    def test_10_actual_orchestrator_missing_native_tool_classifies_before_auth(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture();rt.GRYPE.unlink()
        with self.assertRaises(d.PreflightFailure) as ctx:
            d.run_preflight(BASE,self.reader,self.ar,self.helper,self.aq,self.ap,snapshots,(bundle,rt,identity))
        self.assertEqual((ctx.exception.stage,ctx.exception.kind),("LOCAL_REQUIREMENTS","FILE_MISSING"))
        self.assertFalse(d.AUTH_MARKER.exists());self.assertFalse(d.PROOF_MARKER.exists())
    def test_11_read_bound_fix_is_only_for_declared_historic_report_not_config_or_ar_receipts(self):
        bundle,rt,identity,raw,snapshots,limits=self.fixture()
        p=self.helper.CONFIG/"configurations/config_default";p.write_bytes(b"UNIT_SECRET"+b"x"*16384);p.chmod(0o600)
        with self.assertRaises(d.PreflightFailure) as ctx:
            d.step("PROTECTED_EVIDENCE_RECHECK",lambda:d.unchanged(self.ar,{str(p):d.sha(p.read_bytes())},limits))
        self.assertEqual(ctx.exception.kind,"POLICY_DENIED")
        self.assertNotIn("UNIT_SECRET",str(ctx.exception)+json.dumps(ctx.exception.__dict__))
    def test_12_new_runtime_preserves_all_frozen_controls_except_namespace_and_at_replay_barriers(self):
        old=(BASE/"scripts/step05_h2at_recovery_runtime_once_20261129.py").read_text()
        new=(BASE/d.RUNTIME_PATH).read_text()
        expected=old.replace("H2AT","H2AU").replace("h2at","h2au")
        lines="".join('        "'+name+'",\n' for name in d.AT_NAMES)
        expected=expected.replace('    for name in (\n        ".oldx-step05-h2aq', '    for name in (\n'+lines+'        ".oldx-step05-h2aq',1)
        self.assertEqual(new,expected)
        self.assertIn('fail(role in ("gateway","backend","reader"),"MEDIATOR_RESCAN_FORBIDDEN")',new)

    def test_13_exclusive_preflight_claim_is_private_no_overwrite_or_symlink_reset(self):
        p=self.root/"consumed";d.exclusive_status(p,{"scope":d.AUTH_SCOPE,"state":"CONSUMED"})
        before=p.read_bytes();self.assertEqual(p.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):d.exclusive_status(p,{"state":"RETRY"})
        self.assertEqual(p.read_bytes(),before)
        link=self.root/"link";link.symlink_to(p)
        with self.assertRaises(OSError):d.exclusive_status(link,{"state":"RETRY"})
        self.assertEqual(p.read_bytes(),before);self.assertTrue(link.is_symlink())
if __name__=="__main__":unittest.main()
