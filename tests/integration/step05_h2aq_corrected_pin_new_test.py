"""NEW H2AQ regressions only; no old cases or live SDK/HTTP/Docker/scanners."""
import copy,io,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2];sys.path.insert(0,str(BASE/"scripts"))
import step05_h2aq_four_proofs_corrected_runtime_once_20261129 as q
import step05_h2aq_corrected_runtime_once_20261129 as r
import step05_h2ap_four_manifest_proofs_then_h2ao_once_20261129 as ap
import step05_h2ao_oci_identity as ident
from step05_h2ap_four_proof_handoff_new_test import make # fixtures ONLY; no old test runner/suite.
GOOD="99a455c5bedd435c0f72b0c9aadcb96d8949db9cb1d2bff518416ca1b18e958f"
BAD="99a455c5bedd435c0f72b0c9aacadcb96d8949db9cb1d2bff518416ca1b18e958f"
class H2AQ(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.data={role:make(role) for role in ap.PINS};self.count=0
    def tearDown(self):self.tmp.cleanup()
    def test_01_unmodified_executable_pin_is_exact_owner_64_not_impossible_66(self):
        # No fixture patch of AM_SUMMARY_SHA or hash function in this regression.
        self.assertEqual(r.AM_SUMMARY_SHA,GOOD);self.assertEqual(q.VERIFIED_AM_SHA,GOOD)
        self.assertEqual(len(r.AM_SUMMARY_SHA),64);self.assertEqual(len(BAD),66)
        self.assertEqual(q.pin64(GOOD),GOOD)
        with self.assertRaises(q.Stop):q.pin64(BAD)
        with patch.object(r,"AM_SUMMARY_SHA",BAD),patch.object(r.old,"prerequisites",side_effect=AssertionError("NO_IO")):
            with self.assertRaisesRegex(r.Stop,"NOT_64_HEX"):r.history()
    def test_02_frozen_sources_unchanged_and_corrected_runtime_only_approved_delta(self):
        original=(BASE/"scripts/step05_h2ao_selective_continuation_once_20261129.py").read_bytes()
        self.assertEqual(q.gitblob(original),"5db17708caad89f0c49502eb343c71f3120b1260")
        self.assertEqual(q.gitblob((BASE/q.ENGINE).read_bytes()),q.ENGINE_BLOB)
        self.assertEqual(q.gitblob((BASE/"scripts/step05_h2ap_cached_owner_token.py").read_bytes()),q.TOKEN_BLOB)
        self.assertIn(BAD.encode(),original)
        corrected=(BASE/q.RUNTIME).read_text()
        restored=corrected.replace(GOOD,BAD)
        guard_start=restored.index("def h2aq_parent_guard(");guard_end=restored.index("def cli(",guard_start)
        restored=restored[:guard_start]+restored[guard_end:]
        restored=restored.replace('    h2aq_parent_guard(args)\n','').replace('    fail(re.fullmatch(r"[a-f0-9]{64}",AM_SUMMARY_SHA) is not None,"H2AQ_HISTORY_PIN_NOT_64_HEX")\n','')
        restored=restored.replace("oldx.h2aq.corrected-child-config-selective.v1","oldx.h2ao.exact-child-config-selective.v1")
        restored=restored.replace(".oldx-step05-h2aq-runtime-",".oldx-step05-h2ao-").replace("oldx-h2aq-runtime-","oldx-h2ao-")
        restored=restored.replace("oldx.h2aq.runtime.attempt","oldx.h2ao.attempt").replace("oldx.h2aq.runtime.role","oldx.h2ao.role")
        restored=restored.replace("H2AQ_RUNTIME","H2AO").replace('"""ADDITIVE H2AQ corrected runtime; original frozen H2AO/H2AP are not edited or executed."""','"""H2AO future selective continuation. Default OFF. Never invokes H2AM/H2AN."""')
        self.assertEqual(restored,original.decode())
    def test_03_default_off_and_no_old_entrypoint_invocation(self):
        with patch.object(q,"engine",side_effect=AssertionError("NO_SOURCE_OR_IO")),patch.object(ap,"cli",side_effect=AssertionError("NO_OLD_AP")):
            self.assertEqual(q.cli([]),0)
            self.assertEqual(q.cli(["--owner-approved-h2aq-four-proofs-once"]),0)
        with patch.object(r,"history",side_effect=AssertionError("NO_HISTORY")):self.assertEqual(r.cli([]),0)
    def test_04_all_old_and_new_namespaces_are_replay_barriers(self):
        with patch.multiple(q,ROOT=self.root,MARKER=self.root/q.MARKER.name):
            q.fresh()
            for name in q.LEGACY+q.RUNTIME_NAMES+(q.MARKER.name,):
                p=self.root/name;ap.write_new(p,b"UNIT_CONSUMED")
                with self.assertRaises(q.Stop):q.fresh()
                self.assertEqual(p.read_bytes(),b"UNIT_CONSUMED")
                p.unlink() # ONLY temporary synthetic unit fixture.
    def test_05_prior_ap_exact_prewrite_serialization_and_no_role_attempt(self):
        p=self.root/"old-ap";p.mkdir(mode=0o700)
        value={"scope":ap.SCOPE,"roles":{},"handoff":{"status":"NOT_ATTEMPTED"},"outcome":"STOP_NO_AUTOMATIC_RETRY",
            "failureCode":"PRIOR_H2AM_SUMMARY_SHA_DRIFT","security":"HOLD","production":"OFF_NO_GO"}
        raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode();ap.write_new(p/"summary.json",raw)
        self.assertEqual(len(raw),269)
        with patch.object(q,"OLD_AP_EVIDENCE",p):
            self.assertEqual(q.prior_ap(ap),{str(p/"summary.json"):ap.sha(raw)})
            self.assertEqual((p/"summary.json").read_bytes(),raw)
            ap.write_new(p/"gateway-receipt.json",b"{}")
            with self.assertRaisesRegex(q.Stop,"ROLE_ATTEMPT"):q.prior_ap(ap)
            (p/"gateway-receipt.json").unlink()
            (p/"summary.json").write_bytes(raw+b" ")
            with self.assertRaisesRegex(q.Stop,"UNRECONCILED"):q.prior_ap(ap)
    def history_fixture(self,stage="IMAGE_BINDING",runtime_claim=False):
        evidence=self.root/"am";evidence.mkdir(mode=0o700);glob=self.root/"amglobal";glob.mkdir(mode=0o700)
        summary={"scope":r.old.SCOPE,"planDigest":r.old.plan_digest(),"outcome":"STOP_PARTIAL_NO_AUTOMATIC_RETRY",
            "failure":{"code":"MEDIATOR_HISTORIC_LOCAL_CONFIG_MISMATCH"},"roles":{"mediator":{"stage":stage}}}
        raw=(json.dumps(summary)+"\n").encode();ap.write_new(evidence/"summary.json",raw)
        mark=self.root/"ammark";ap.write_new(mark,json.dumps({"started":True,"scope":r.old.plan_digest(),"attempt":"b"*32}).encode())
        historical=self.data["mediator"]["report"];report_sha=ap.sha(historical);scan_name="mediator-historic-grype.json"
        value={"status":"COMPLETE","rawSha256":report_sha,"ref":r.REFS["mediator"],"imageId":self.data["mediator"]["cfg"],
            "scope":r.old.SCOPE,"role":"mediator","attempt":"b"*32,"evidence":str(evidence),"rawFile":scan_name}
        ap.write_new(evidence/"mediator-scan.json",json.dumps(value).encode());ap.write_new(evidence/scan_name,historical)
        ap.write_new(glob/(r.PINS["mediator"][1]+"-scan.json"),json.dumps(value).encode())
        if runtime_claim:ap.write_new(evidence/"mediator-runtime.json",b"{}")
        an=self.root/"an";ap.write_new(an,("ATTEMPT_CONSUMED=TRUE\nSOURCE=8f5df51075d6cc42f0d32ad0c730b14611c03f87\nALL_FOUR_CHILDREN_VERIFIED\n"+
            "".join("ROLE="+role+" PULL_ATTEMPT_STARTED\nROLE="+role+" VERIFIED_IMAGE_ID=sha256:"+"0"*64+"\n" for role in ("gateway","backend","reader"))).encode())
        paths={}
        for name in ("H2AJ","H2AK","HISTORIC"):
            p=self.root/name;ap.write_new(p,b"UNIT_OLD_UNCHANGED");paths[name]=p
        return evidence,glob,mark,an,historical,raw,paths
    def semantic_history(self,stage="IMAGE_BINDING",runtime_claim=False):
        evidence,glob,mark,an,hist,raw,paths=self.history_fixture(stage,runtime_claim)
        # Hash is an explicit double for synthetic bytes, never an owner-file verification.
        # Production AM_SUMMARY_SHA stays UNPATCHED; test01 separately enforces its exact value.
        real=r.sha256;hash_double=lambda b:GOOD if b==raw else real(b)
        with patch.multiple(r,AM_EVIDENCE=evidence,AM_GLOBAL=glob,AN_MARKER=an),patch.object(r,"sha256",side_effect=hash_double),patch.multiple(r.old,MARKER=mark,HISTORIC_RAW_SHA256=ap.sha(hist),**paths),patch.object(r.old,"prerequisites",return_value=(hist,{"imageId":self.data["mediator"]["cfg"]})):
            return r.history()
    def test_06_corrected_pin_keeps_full_old_history_semantic_checks(self):
        out=self.semantic_history();self.assertEqual(out[0],self.data["mediator"]["report"])
    def test_07_matching_hash_never_overrides_wrong_stage_or_prior_runtime(self):
        with self.assertRaisesRegex(r.Stop,"EXACT_PRE_RUNTIME"):self.semantic_history(stage="RUNTIME")
    def test_08_any_prior_runtime_claim_still_blocks(self):
        with self.assertRaisesRegex(r.Stop,"ALREADY_ATTEMPTED"):self.semantic_history(runtime_claim=True)
    def workflow(self,fail=None):
        self.count+=1;e=self.root/("e"+str(self.count));e.mkdir(mode=0o700);calls=[];refs={role:v["ref"] for role,v in self.data.items()}
        def fetch(role,token):
            calls.append(role)
            if fail=="auth":raise ap.Stop("HTTP_ERROR_NO_RETRY",401)
            raw=self.data[role]["raw"]+(b"bad" if fail=="hash" and role=="gateway" else b"")
            return raw,{"status":200,"type":"application/vnd.oci.image.manifest.v1+json","digest":None}
        patches=[patch.object(ap,"REFS",refs),patch.object(ap,"REPORT_SHA",ap.sha(self.data["mediator"]["report"])),patch.object(ap,"MED_CONFIG",self.data["mediator"]["cfg"])]
        for p in patches:p.start();self.addCleanup(p.stop)
        return q.proof_class(ap)(e,self.root/("marker"+str(self.count)),ident,self.data["mediator"]["report"],fetch=fetch),calls
    def bundle(self):
        self.count+=1;b=self.root/("bundle"+str(self.count));b.mkdir(mode=0o700)
        for path in list(ap.FROZEN)+[q.RUNTIME]:
            p=b/path;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);ap.write_new(p,(BASE/path).read_bytes())
        return b
    def test_09_new_namespace_four_verified_proofs_and_mediator_reuse_no_scanner(self):
        w,calls=self.workflow();w.acquire("UNIT_TOKEN");w.verify_proofs()
        self.assertEqual(calls,list(ap.PINS));self.assertEqual(w.summary["scope"],q.SCOPE)
        self.assertEqual(json.loads(w.marker.read_bytes())["scope"],q.SCOPE)
        self.assertEqual(w.summary["mediatorScan"],"HISTORICAL_57_NO_RESCAN")
        self.assertEqual(w.summary["handoff"]["status"],"NOT_ATTEMPTED")
    def test_10_auth_and_identity_failure_stop_before_handoff_no_retry(self):
        for mode,expected in (("auth",["mediator"]),("hash",["mediator","gateway"])):
            w,calls=self.workflow(mode)
            with self.assertRaises(Exception):w.acquire("UNIT_TOKEN")
            self.assertEqual(calls,expected);self.assertEqual(w.summary["handoff"]["status"],"NOT_ATTEMPTED")
            self.assertTrue(w.marker.exists())
    def test_11_exact_new_runtime_blob_and_one_separate_handoff_after_four_proofs(self):
        w,calls=self.workflow();bundle=self.bundle();invocations=[]
        with patch.object(ap,"cli",side_effect=AssertionError("NO_OLD_ENTRYPOINT")):
            with self.assertRaises(Exception):w.handoff(bundle,True,lambda *args:invocations.append(args))
            w.acquire("UNIT_TOKEN")
            with self.assertRaises(Exception):w.handoff(bundle,False,lambda *args:invocations.append(args))
            def invoke(*args):invocations.append(args);return {"exitCode":0,"outcome":"COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED"}
            w.handoff(bundle,True,invoke)
            with self.assertRaises(Exception):w.handoff(bundle,True,invoke)
        self.assertEqual(len(invocations),1);self.assertEqual(calls,list(ap.PINS))
        (bundle/q.RUNTIME).write_bytes(b"tampered")
        with self.assertRaisesRegex(q.Stop,"RUNTIME_BLOB_DRIFT"):q.verify_bundle(ap,bundle)
    def test_12_corrected_runtime_parent_requires_complete_four_proofs_and_no_extra_get(self):
        evidence=self.root/"parent";evidence.mkdir(mode=0o700);proofs=evidence/"proofs";proofs.mkdir(mode=0o700)
        parent=self.root/q.MARKER.name
        ap.write_new(parent,json.dumps({"scope":q.SCOPE,"refs":r.REFS,"evidence":str(evidence)}).encode())
        summary={"scope":q.SCOPE,"outcome":"FOUR_PROOFS_COMPLETE","handoff":{"status":"ATTEMPTED"},
            "roles":{role:{"status":"COMPLETE","ref":r.REFS[role],"rawSha256":r.PINS[role][1]} for role in r.PINS}}
        ap.write_new(evidence/"summary.json",json.dumps(summary).encode())
        args=types.SimpleNamespace(allow_one_mediator_manifest_get=False,oauth_token_fd=None,manifest_directory=proofs)
        with patch.object(r,"ROOT",self.root):
            r.h2aq_parent_guard(args)
            args.allow_one_mediator_manifest_get=True
            with self.assertRaisesRegex(r.Stop,"NO_ADDITIONAL"):r.h2aq_parent_guard(args)
            args.allow_one_mediator_manifest_get=False
            summary["roles"]["reader"]["status"]="ATTEMPTED";(evidence/"summary.json").write_bytes(json.dumps(summary).encode())
            with self.assertRaisesRegex(r.Stop,"FOUR_VERIFIED"):r.h2aq_parent_guard(args)
    def test_13_handoff_invokes_corrected_file_only_and_validates_new_summary_scope(self):
        bundle=self.bundle();proofs=self.root/"proofs";proofs.mkdir();evidence=self.root/"child";evidence.mkdir(mode=0o700)
        summary={"scope":"oldx.h2aq.corrected-child-config-selective.v1","outcome":"COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED",
            "roles":{role:{"scan":"COMPLETE","runtime":"COMPLETE"} for role in ap.PINS}}
        raw=json.dumps(summary).encode();location="/root/oldx-h2aq-runtime-selective-20261129T010203Z-aaaaaaaa";captured=[]
        class Child:
            returncode=0
            def poll(self):return 0
            def wait(self,timeout):return 0
        def popen(argv,**kwargs):
            captured.append(argv);kwargs["stdout"].write(("H2AQ_RUNTIME_PRIVATE_EVIDENCE="+location+"\nH2AQ_RUNTIME_SUMMARY_SHA256="+ap.sha(raw)+"\n").encode())
            kwargs["stdout"].flush();return Child()
        real=ap.private_read
        def read(path,*args):
            return raw if str(path)==location+"/summary.json" else real(path,*args)
        with patch.object(q.subprocess,"Popen",side_effect=popen),patch.object(ap,"private_read",side_effect=read):
            out=q.invoke_runtime(ap,bundle,proofs,evidence)
        self.assertEqual(len(captured),1);self.assertTrue(captured[0][2].endswith(q.RUNTIME))
        self.assertNotIn("step05_h2ao_selective",str(captured))
        self.assertNotIn("--allow-one-mediator-manifest-get",captured[0])
        self.assertEqual(out["outcome"],"COMPLETE_OFF_EVIDENCE_SECURITY_REVIEW_REQUIRED")
if __name__=="__main__":unittest.main()
