"""NEW H2AW focused schema/guard fixtures only; no live tools or old suites."""
import ast,contextlib,datetime,io,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2aw_runtime_only_once_20261129 as r
import step05_h2aw_runtime_support as s
import step05_h2av_retained_proofs as proofs
NOW=datetime.datetime(2026,11,29,18,tzinfo=datetime.timezone.utc)
class H2AW(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.stack=contextlib.ExitStack()
    def tearDown(self):self.stack.close();self.tmp.cleanup()
    def write(self,p,v):
        p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        p.write_bytes(v if isinstance(v,bytes) else (json.dumps(v,sort_keys=True,indent=2)+"\n").encode());p.chmod(0o600);return p
    def database(self):
        db=self.root/"db";(db/"6").mkdir(parents=True,mode=0o700)
        self.write(db/"6/vulnerability.db",b"UNIT_FAKE_DB_NOT_EXECUTED")
        return db,{"valid":True,"schemaVersion":"v6.1.3","built":"2026-11-29T17:00:00Z","path":str(db/"6/vulnerability.db")}
    def prior(self):
        directory=self.root/r.AV_DIRECTORY;directory.mkdir(mode=0o700)
        plan=r.sha256(json.dumps({"scope":"oldx.h2av.corrected-child-config-selective.v1","refs":r.REFS,"priorSummary":r.AM_SUMMARY_SHA},sort_keys=True).encode())
        summary={"scope":"oldx.h2av.corrected-child-config-selective.v1","planDigest":plan,"outcome":"STOP_PARTIAL_NO_AUTOMATIC_RETRY",
                 "failure":{"code":"EXISTING_DB_SCHEMA_UNSUPPORTED","detail":{}}}
        p=self.write(directory/"summary.json",summary)
        # Synthetic summary SHA only; golden production pin checked UNPATCHED in test01.
        self.stack.enter_context(patch.object(r,"AV_SUMMARY_SHA",r.sha256(p.read_bytes())))
        self.write(self.root/".oldx-step05-h2av-runtime-local-readonly-preflight-once-20261129",
            {"scope":plan,"attempt":"73219b0d"+"a"*24,"started":True})
        self.write(directory/"command-0002.json",{"stage":"[PRIVATE_PATH] db status","exitCode":0,"timedOut":False,"truncated":False,
            "byteOverflow":False,"captureIncomplete":False,"reason":None})
        self.write(directory/"grype-config.json",s.db_config(self.root/".cache/grype/db"))
        retained={"parentSha256":proofs.PARENT_SHA,"runtimeSummarySha256":"a"*64,"proofSha256":{role:p[1] for role,p in r.PINS.items()}}
        self.write(directory/"retained-proof-reuse.json",{"status":"FOUR_EXISTING_PROOFS_VERIFIED","parentSha256":retained["parentSha256"],
            "priorRuntimeSummarySha256":retained["runtimeSummarySha256"],"proofSha256":retained["proofSha256"],"newRegistryRequests":0})
        names=("step05_h2av_runtime_only_once_20261129.py","step05_h2av_runtime_support.py","step05_h2av_retained_proofs.py",
               "step05_h2ao_oci_identity.py","step05_h2am_acceptance_support.py","step05_h2am_selective_acceptance_once_20261128.py")
        self.write(directory/"source-hashes.json",{n:r.sha256((BASE/"scripts"/n).read_bytes()) for n in names})
        return directory,retained
    def test_01_production_golden_pins_and_actual_v613_validator(self):
        self.assertEqual(r.AV_SUMMARY_SHA,"adcf288c9c5a8808f72025b6ac6e51079386b9dfce73801c016dda1d7de5f70f")
        self.assertEqual(proofs.PARENT_SHA,"909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1")
        self.assertIs(r.verify_retained,proofs.verify)
        db,value=self.database()
        for schema in ("v6.1.3","v6.0.0","v6.12.34"):
            answer=r.validate_db({**value,"schemaVersion":schema},db,NOW)
            self.assertEqual(answer["schemaVersion"],schema);self.assertEqual(answer["ageSeconds"],3600)
    def test_02_bare_wrong_major_malformed_unicode_and_wrong_types_reject(self):
        db,value=self.database()
        for schema in ("6.1.3","v5.1.3","v7.1.3","V6.1.3","v6.1","v6.-1.3"," v6.1.3","v6.1.3\n","v6.1.3extra","v6.١.3","",None,6,True,{},[]):
            with self.subTest(schema=schema),self.assertRaisesRegex(r.Stop,"SCHEMA_UNSUPPORTED"):
                r.validate_db({**value,"schemaVersion":schema},db,NOW)
    def test_03_actual_corrected_code_still_requires_valid_hash_status_utc_age_and_path(self):
        db,value=self.database()
        for change in ({"valid":False},{"valid":1},{"error":"UNIT_PRIVATE_ERROR"},{"built":"2026-11-29T17:00:00"},
            {"built":"2026-11-29T17:00:00+01:00"},{"built":"2026-11-20T00:00:00Z"},{"built":"2026-11-30T00:00:00Z"},{"path":"/UNIT_WRONG_PATH"}):
            with self.subTest(change=change),self.assertRaises(r.Stop):r.validate_db({**value,**change},db,NOW)
        p=db/"6/vulnerability.db";p.chmod(0o666)
        with self.assertRaisesRegex(r.Stop,"OWNER_MODE"):r.validate_db(value,db,NOW)
        p.chmod(0o600);other=db/"original";p.rename(other);p.symlink_to(other)
        with self.assertRaisesRegex(r.Stop,"PATH_IDENTITY"):r.validate_db(value,db,NOW)
    def test_04_support_change_is_exactly_one_schema_prefix_all_other_checks_identical(self):
        new=(BASE/"scripts/step05_h2aw_runtime_support.py").read_text();old=(BASE/"scripts/step05_h2av_runtime_support.py").read_text()
        self.assertEqual(new.replace('r"v6\\.','r"6\\.'),old)
        cfg=s.db_config(self.root/"db")
        self.assertTrue(cfg["db"]["validate-by-hash-on-start"]);self.assertTrue(cfg["db"]["validate-age"])
        self.assertEqual(cfg["db"]["max-allowed-built-age"],"120h0m0s");self.assertFalse(cfg["db"]["auto-update"])
        self.assertFalse(cfg["external-sources"]["enable"]);self.assertEqual(s.DB_STATUS_TIMEOUT,180)
    def test_05_exact_prior_av_schema_stop_source_receipts_and_four_proof_reference_are_read_only(self):
        directory,retained=self.prior()
        before={str(p):r.sha256(p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        snaps=r.prior_av_stop(self.root,r.REFS,retained)
        self.assertIn(str(directory/"summary.json"),snaps);self.assertEqual(len(retained["proofSha256"]),4)
        self.assertEqual(before,{str(p):r.sha256(p.read_bytes()) for p in self.root.rglob("*") if p.is_file()})
    def test_06_ambiguous_old_runtime_or_scan_marker_blocks_without_reset(self):
        directory,retained=self.prior();p=self.write(self.root/".oldx-step05-h2av-runtime-selective-continuation-once-20261129",{"consumed":True})
        before=p.read_bytes()
        with self.assertRaisesRegex(r.Stop,"AMBIGUOUS"):r.prior_av_stop(self.root,r.REFS,retained)
        self.assertEqual(p.read_bytes(),before);p.unlink() # synthetic fixture only
        p=self.write(directory/"gateway-grype.json",b"UNIT_PARTIAL_SCAN")
        with self.assertRaisesRegex(r.Stop,"ALREADY_ATTEMPTED"):r.prior_av_stop(self.root,r.REFS,retained)
        self.assertEqual(p.read_bytes(),b"UNIT_PARTIAL_SCAN")
    def test_07_prior_summary_and_source_hash_tamper_fail_closed(self):
        directory,retained=self.prior();p=directory/"summary.json";before=p.read_bytes();p.write_bytes(before+b" ")
        with self.assertRaisesRegex(r.Stop,"SUMMARY_SHA_DRIFT"):r.prior_av_stop(self.root,r.REFS,retained)
        p.write_bytes(before);p=directory/"source-hashes.json";value=json.loads(p.read_bytes());value["step05_h2av_runtime_support.py"]="0"*64;self.write(p,value)
        with self.assertRaisesRegex(r.Stop,"SOURCE_DRIFT"):r.prior_av_stop(self.root,r.REFS,retained)
    def test_08_default_off_and_consumed_new_marker_production_off(self):
        with patch.object(r,"history",side_effect=AssertionError("NO_PRIVATE_READ")),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(r.cli([]),0)
        self.assertEqual(out.getvalue(),"H2AW_RUNTIME=OFF_NEW_RUNTIME_ONLY_APPROVAL_REQUIRED\n")
        with patch.multiple(r,ROOT=self.root,MARKER=self.root/"aw-main",PREFLIGHT_MARKER=self.root/"aw-pre",GLOBAL=self.root/"aw-global"),patch.object(r.platform,"system",return_value="Linux"),patch.object(r.platform,"release",return_value="microsoft"):
            self.write(r.PREFLIGHT_MARKER,{"consumed":True});before=r.PREFLIGHT_MARKER.read_bytes()
            with self.assertRaises(r.Stop):r.cli(["--owner-approved-h2aw-runtime-only-once"])
            self.assertEqual(r.PREFLIGHT_MARKER.read_bytes(),before);self.assertFalse(r.MARKER.exists())
    def test_09_isolated_cold_default_off_and_old_source_tamper_have_no_private_output(self):
        import shutil
        bundle=self.root/"cold";bundle.mkdir()
        for name in (Path(r.__file__).name,*r.FROZEN):shutil.copyfile(BASE/"scripts"/name,bundle/name)
        command=[sys.executable,"-I","-B",str(bundle/Path(r.__file__).name)]
        good=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        self.assertEqual((good.returncode,good.stderr),(0,b""));self.assertIn(b"OFF_NEW_RUNTIME_ONLY_APPROVAL_REQUIRED",good.stdout)
        p=bundle/"step05_h2av_runtime_support.py";p.write_bytes(p.read_bytes()+b"\n# UNIT_DRIFT\n")
        bad=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        self.assertEqual((bad.returncode,bad.stdout,bad.stderr),(2,b"H2AW_RUNTIME_STOP=FROZEN_SOURCE_DRIFT\n",b""))
    def test_10_runtime_acceptance_and_image_probe_controls_preserved_exactly(self):
        def acceptance(path):
            code=path.read_text();node=next(n for n in ast.parse(code).body if isinstance(n,ast.ClassDef) and n.name=="Acceptance")
            return ast.get_source_segment(code,node)
        old=acceptance(BASE/"scripts/step05_h2av_runtime_only_once_20261129.py")
        new=acceptance(Path(r.__file__))
        self.assertEqual(new,old.replace("H2AV","H2AW").replace("h2av","h2aw"))
        with self.assertRaisesRegex(r.Stop,"MEDIATOR_RESCAN_FORBIDDEN"):r.Acceptance.scan(type("Unit",(),{})(),"mediator")
        self.assertEqual(r.FROZEN["step05_h2av_retained_proofs.py"],"a448501a461709a8a5b842006c3ad27ae06f8541")
if __name__=="__main__":unittest.main()
