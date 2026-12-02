"""New A2K source-only offline tests; never call Docker/Syft/Grype/Cloud."""
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

a2k = runpy.run_path(str(Path(__file__).with_name("step05-a2k-four-new-a2j-sbom-grype-once.py")))
Stop = a2k["Stop"]
CHILDREN = a2k["CHILDREN"]
SOURCE = a2k["SOURCE"]


class A2KOfflineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.journal = self.root / "pub.jsonl"
        self.marker = self.root / "new-scan-marker"
        self.local = {}
        rows = [{"outcome":"CONSUMED", "sourceRevision":SOURCE,
                 "tag":"a2j-ce36252695a9-" + "a"*24}]
        for i, (role, digest) in enumerate(CHILDREN.items(), 1):
            image = "sha256:" + str(i) * 64
            tag = f"asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/role-{role}:" + rows[0]["tag"]
            self.local[role] = {"imageId":image,"localTag":tag}
            rows += [
                {"outcome":"ABOUT_TO_PUSH","role":role,"ref":tag},
                {"outcome":"DIGEST_AND_CONFIG_BOUND","role":role,
                 "image":tag.rsplit(":",1)[0]+"@"+digest,
                 "localImageId":image,"configDigest":image,
                 "sourceProvenanceSha256":"a"*64}
            ]
        rows += [{"outcome":"FOUR_PUBLISHED_SECURITY_HOLD","digests":CHILDREN}]
        self.rows = rows
        self.write()

    def write(self):
        self.journal.write_text("".join(json.dumps(x) + "\n" for x in self.rows),encoding="utf-8")
        os.chmod(self.journal, 0o600)

    def saved(self):
        get = a2k["safe_journal"]
        with patch.dict(get.__globals__, {"JOURNAL":self.journal, "MARK":self.marker}):
            return get()

    def test_default_off_no_approval(self):
        with patch.dict(a2k["main"].__globals__,
                        {"preflight":lambda: self.fail("preflight called")}):
            self.assertEqual(a2k["main"]([]), 2)
            self.assertFalse(self.marker.exists())

    def test_exact_four_digest_and_local_tag_binding(self):
        with patch.object(os, "geteuid", return_value=0):
            data = self.saved()
        self.assertEqual(list(data), list(CHILDREN))
        self.assertEqual(data["mediator"]["localTag"],self.local["mediator"]["localTag"])

    def test_reject_wrong_child_digest(self):
        self.rows[-1]["digests"] = dict(CHILDREN, mediator="sha256:" + "b"*64)
        self.write()
        with self.assertRaises(Stop):
            self.saved()

    def test_reject_consumed_new_scan_marker(self):
        self.marker.write_text("CONSUMED")
        with self.assertRaises(Stop):
            self.saved()

    def test_syft_source_tag_binding_and_package_nonzero(self):
        p = self.root / "syft.json"
        rec = self.local["mediator"]
        p.write_text(json.dumps({"artifacts":[{"name":"libc6"}],
                                 "source":{"target":{"userInput":"docker:"+rec["localTag"]}}}))
        self.assertEqual(a2k["parse_sbom"](p, rec),1)
        p.write_text(json.dumps({"artifacts":[], "source":{"target":{"userInput":rec["localTag"]}}}))
        with self.assertRaises(Stop):
            a2k["parse_sbom"](p,rec)

    def test_grype_counts_require_db(self):
        p = self.root / "grype.json"
        p.write_text(json.dumps({"matches":[{"vulnerability":{"severity":"High"}}],
                                 "descriptor":{"db":{"schemaVersion":6, "built":"2026-11-28"}}}))
        self.assertEqual(a2k["parse_grype"](p)[1]["High"],1)
        p.write_text(json.dumps({"matches":[],"descriptor":{"db":{}}}))
        with self.assertRaises(Stop):
            a2k["parse_grype"](p)

    def test_image_rejects_enabled_and_tag_id_mismatch(self):
        role = "mediator"
        rec = dict(self.local[role])
        config = {"User":"65532:65532", "WorkingDir":"/app",
                  "Entrypoint":["/nodejs/bin/node"],
                  "Cmd":["functions/staging-marketplace/four-role/mediator.mjs"],
                  "Env":["OLDX_H2AH_ENABLED=false"],
                  "Labels":{"oldx.repair.role":role,"oldx.a2c.source":SOURCE}}
        local = {"Id":rec["imageId"],"Os":"linux","Architecture":"amd64","Config":config}
        f = a2k["image_check"]
        with patch.dict(f.__globals__, {"call":lambda *args,**kw:json.dumps([local]).encode()}):
            self.assertTrue(f(role,rec,{}))
            local["Config"]["Env"]=["OLDX_H2AH_ENABLED=true"]
            with self.assertRaises(Stop):
                f(role,rec,{})
        local["Config"]["Env"]=["OLDX_H2AH_ENABLED=false"]
        seen = iter([json.dumps([local]).encode(),json.dumps([dict(local,Id="sha256:"+"9"*64)]).encode()])
        with patch.dict(f.__globals__, {"call":lambda *args,**kw:next(seen)}):
            with self.assertRaises(Stop):
                f(role,rec,{})


if __name__ == "__main__":
    unittest.main()
