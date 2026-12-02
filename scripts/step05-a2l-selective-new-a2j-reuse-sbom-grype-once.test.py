"""A2L focused OFFLINE tests; do NOT run Docker/Syft/Grype/Cloud."""
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

mod = runpy.run_path(str(Path(__file__).with_name(
    "step05-a2l-selective-new-a2j-reuse-sbom-grype-once.py")))
STOP = mod["Stop"]

class SelectiveA2LTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.ref = "asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/mediator:a2j-test"
        self.rec = {"localTag":self.ref, "imageId":"sha256:" + "1"*64,
                    "configDigest":"sha256:" + "2"*64,
                    "child":"sha256:" + "3"*64}
        self.sbom = self.d / "mediator.syft.json"

    def sbom_record(self, *, user=None, image=None, type_="image", tags=None):
        return {"artifacts":[{"name":"libc6"}, {"name":"nodejs"}],
                "source":{"type":type_,
                    "metadata":{"userInput":self.ref if user is None else user,
                        "imageID":self.rec["imageId"] if image is None else image,
                        "tags": [] if tags is None else tags}}}

    def parse(self, obj):
        self.sbom.write_text(json.dumps(obj))
        return mod["parse_sbom"](self.sbom,self.rec)

    def test_default_off_requires_new_exact_approval(self):
        main=mod["main"]
        with patch.dict(main.__globals__,{"preflight":lambda: self.fail("preflight called")}):
            self.assertEqual(main([]),2)
        self.assertFalse((self.d/"a2l-marker").exists())

    def test_saved_syft_native_metadata_identity(self):
        self.assertEqual(self.parse(self.sbom_record()),2)

    def test_native_syft_tags_fallback_identity(self):
        self.assertEqual(self.parse(self.sbom_record(user="", tags=[self.ref])),2)

    def test_wrong_tag_rejected(self):
        with self.assertRaises(STOP):
            self.parse(self.sbom_record(user="docker:wrong-tag"))

    def test_wrong_image_id_rejected(self):
        with self.assertRaises(STOP):
            self.parse(self.sbom_record(image="sha256:"+"f"*64))

    def test_missing_metadata_or_source_type_rejected(self):
        with self.assertRaises(STOP):
            self.parse({"artifacts":[{"name":"libc"}],"source":{"type":"image","target":{"userInput":self.ref}}})
        with self.assertRaises(STOP):
            self.parse(self.sbom_record(type_="directory"))

    def test_empty_artifact_list_rejected(self):
        obj = self.sbom_record()
        obj["artifacts"] = []
        with self.assertRaises(STOP):
            self.parse(obj)

    def test_grype_requires_db_and_counts_high(self):
        grype=self.d/"grype.json"
        grype.write_text(json.dumps({"matches":[{"vulnerability":{"severity":"High"}}],
                                     "descriptor":{"db":{"schemaVersion":6,"built":"2026-11-28"}}}))
        self.assertEqual(mod["parse_grype"](grype)[1]["High"],1)
        grype.write_text(json.dumps({"matches":[],"descriptor":{"db":{}}}))
        with self.assertRaises(STOP):
            mod["parse_grype"](grype)

    def test_no_repeat_old_mediator_syft_and_new_marker(self):
        body=Path(mod["__file__"]).read_text()
        self.assertIn('if role == "mediator":',body)
        self.assertIn('sbom = verify_saved_mediator(rec)',body)
        self.assertIn('else:\n                    sbom = OUT / (role + ".syft.json")',body)
        self.assertIn('os.O_CREAT | os.O_EXCL',body)
        self.assertIn('OLD_A2K_MARK',body)
        self.assertIn('MEDIATOR_SBOM_SHA',body)

if __name__=="__main__":
    unittest.main()
