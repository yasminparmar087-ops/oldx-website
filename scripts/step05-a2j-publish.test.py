"""Focused offline checks for retained-image publication."""
import runpy
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

publish = runpy.run_path(str(Path(__file__).with_name("step05-a2j-publish.py")))
SOURCE, SCOPE, Stop = (publish[name] for name in ("SOURCE", "SCOPE", "Stop"))
IMAGE = "sha256:" + "1" * 64
CHILD = "sha256:" + "a" * 64
ATTEMPT = "b" * 24


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.marker = {"scope": SCOPE, "sourceRevision": SOURCE,
                       "approvedCodeRevision": SOURCE, "attempt": ATTEMPT}
        self.summary = {**self.marker, "status": "ALL_FOUR_LOCAL_OFF_PASS_SECURITY_HOLD",
                        "phase": "COMPLETE", "production": "OFF", "security": "HOLD", "roles": {}}
        for number, role in enumerate(publish["IMAGES"], 1):
            image_id = "sha256:" + str(number) * 64
            self.summary["roles"][role] = {
                "imageId": image_id, "provenanceSha256": "c" * 64, "buildExit": 0,
                "status": "PASS", "configVerified": True,
                "runtime": {"imageId": image_id, "status": "PASS", "cleanup": "REMOVED",
                            "primaryFailure": None, "shutdown": {"exit": 0, "oom": False}}}
        self.image = {"Id": IMAGE, "Os": "linux", "Architecture": "amd64", "Size": 1000,
                      "Config": {"WorkingDir": "/app", "User": "65532:65532", "StopSignal": "SIGTERM",
                                 "Entrypoint": ["/nodejs/bin/node"],
                                 "Cmd": ["functions/staging-marketplace/four-role/mediator.mjs"],
                                 "Env": ["OLDX_H2AH_ENABLED=false"],
                                 "Labels": {"oldx.repair.attempt": ATTEMPT, "oldx.repair.role": "mediator",
                                            "oldx.a2c.scope": SCOPE, "oldx.a2c.source": SOURCE}}}
        self.manifest = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "schemaVersion": 2,
                         "config": {"digest": IMAGE}, "layers": [{"digest": "sha256:" + "f" * 64}]}

    def test_default_off_and_malformed_approval(self):
        main = publish["main"]
        with patch.dict(main.__globals__, {"publish": lambda _: self.fail("publish called")}):
            self.assertEqual(main([]), 2)
            self.assertEqual(main([publish["APPROVAL"], "invalid"]), 2)

    def test_saved_pass_requires_matching_source_role_and_cleanup(self):
        verify = publish["verify_summary"]
        self.assertEqual(verify(self.marker, self.summary), self.summary["roles"])
        for field, value in (("sourceRevision", "a" * 40), ("phase", "PREFLIGHT")):
            with self.subTest(field=field), self.assertRaises(Stop):
                verify(self.marker, {**self.summary, field: value})
        for key, value in (("cleanup", "UNKNOWN"), ("imageId", CHILD)):
            summary = deepcopy(self.summary)
            summary["roles"]["reader"]["runtime"][key] = value
            with self.subTest(key=key), self.assertRaises(Stop):
                verify(self.marker, summary)

    def test_exact_local_image_requires_single_off_flag_and_ownership(self):
        verify = publish["verify_image"]
        self.assertEqual(verify(self.image, IMAGE, "mediator", ATTEMPT), 1000)
        with self.assertRaises(Stop):
            verify(self.image, IMAGE, "mediator", "0" * 24)
        self.image["Config"]["Env"].append("OLDX_H2AH_ENABLED=true")
        with self.assertRaises(Stop):
            verify(self.image, IMAGE, "mediator", ATTEMPT)

    def test_remote_requires_tag_and_immutable_readback_of_same_child(self):
        verify = publish["verify_remote"]
        url = "https://registry.example/manifests/"
        with patch.dict(verify.__globals__, {"manifest": unittest.mock.Mock(
                side_effect=[(CHILD, self.manifest), (CHILD, self.manifest)])}):
            self.assertEqual(verify(url, "tag", "token", ("config", IMAGE)), (CHILD, IMAGE))
            self.assertEqual(verify.__globals__["manifest"].call_args_list,
                             [unittest.mock.call(url + "tag", "token"),
                              unittest.mock.call(url + CHILD, "token")])

    def test_containerd_index_binds_exact_platform_child_before_publication(self):
        binding = publish["image_binding"]
        image = {**self.image, "Descriptor": {
            "digest": IMAGE, "mediaType": "application/vnd.oci.image.index.v1+json"}}
        selected = {**self.image, "Id": CHILD, "Descriptor": {
            "digest": CHILD, "mediaType": self.manifest["mediaType"]}}
        self.assertEqual(binding(image, lambda: selected), ("manifest", CHILD))
        with self.assertRaises(Stop):
            binding(image, lambda: {**selected, "Architecture": "arm64"})
        verify = publish["verify_remote"]
        with patch.dict(verify.__globals__, {"manifest": unittest.mock.Mock(
                side_effect=[(CHILD, self.manifest), (CHILD, self.manifest)])}):
            self.assertEqual(verify("https://registry.example/manifests/", "tag", "token",
                                    ("manifest", CHILD)), (CHILD, IMAGE))

    def test_remote_rejects_retargeted_historical_index_and_wrong_config(self):
        verify = publish["verify_remote"]
        cases = [
            [(CHILD, self.manifest), (IMAGE, self.manifest)],
            [(next(iter(publish["HISTORICAL_CHILDREN"])), self.manifest)],
            [(CHILD, {**self.manifest, "mediaType": "application/vnd.oci.image.index.v1+json"})] * 2,
            [(CHILD, {**self.manifest, "config": {"digest": CHILD}})] * 2,
        ]
        for reads in cases:
            with self.subTest(reads=reads), patch.dict(verify.__globals__, {
                    "manifest": unittest.mock.Mock(side_effect=reads)}), self.assertRaises(Stop):
                verify("https://registry.example/manifests/", "tag", "token", ("config", IMAGE))


if __name__ == "__main__":
    unittest.main()
