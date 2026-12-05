"""Essential offline regressions for the retained signed-subject continuation."""

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).with_name("step05-a3v-signed-continuation.py")
NEW = runpy.run_path(str(SCRIPT))["signed_checks"].__globals__
POST = NEW["POST_BUILD"]
POLICY = POST["load_policy"]()
RECIPE = POLICY["decode"](POST["RECIPE"].read_bytes())
CHILD = NEW["CHILD"].removeprefix("sha256:")


def signed_config(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


def fixture():
    source = RECIPE["source"]["gitSource"]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": POLICY["PREDICATE"],
        "subject": [{"name": NEW["HTTPS_SUBJECT"], "digest": {"sha256": CHILD}}],
        "predicate": {
            "buildDefinition": {
                "buildType": POLICY["BUILD_TYPE"],
                "externalParameters": {"buildConfig": signed_config(RECIPE)},
                "resolvedDependencies": [{"uri": "git+" + source["url"],
                                          "digest": {"sha1": source["revision"]}}],
            },
            "runDetails": {
                "builder": {"id": POLICY["BUILDER"]},
                "metadata": {"invocationId": "https://cloudbuild.googleapis.com/v1/projects/38472235077/"
                                             "locations/asia-south1/builds/" + NEW["JOB"]},
            },
        },
    }


class SignedContinuationTests(unittest.TestCase):
    def test_only_literal_approved_https_tag_is_added(self):
        statement = fixture()
        original = deepcopy(statement)
        self.assertTrue(all(NEW["signed_checks"](statement, RECIPE, POLICY).values()))
        self.assertEqual(statement, original)
        tag, = RECIPE["images"]
        repo = tag.rsplit(":", 1)[0]
        for name in (tag, repo, repo + "@sha256:" + CHILD):
            statement["subject"][0]["name"] = name
            POLICY["verify_statement"](statement, RECIPE, CHILD, NEW["JOB"])
            self.assertTrue(all(NEW["signed_checks"](statement, RECIPE, POLICY).values()))
        approved = NEW["HTTPS_SUBJECT"]
        for name in (approved + "?x=1", approved + "#x", approved + "/", " " + approved,
                     approved.replace("https://", "https://user@"),
                     approved.replace(".dev/", ".dev:443/"), approved.replace(".dev/", ".net/"),
                     approved.replace("/oldx-staging/", "/other/"), "https://" + repo,
                     "https://" + repo + "@sha256:" + CHILD, approved.replace(":a3v-", ":old-")):
            with self.subTest(name=name):
                statement["subject"][0]["name"] = name
                self.assertFalse(NEW["signed_checks"](statement, RECIPE, POLICY)["SUBJECT"])

    def test_subject_cardinality_digest_and_all_remaining_checks(self):
        statement = fixture()
        subject, = statement["subject"]
        for subjects in ([subject, subject], [], [{**subject, "digest": {"sha256": "0" * 64}}],
                         [{**subject, "digest": {"sha256": CHILD, "sha512": "0" * 128}}]):
            statement["subject"] = subjects
            self.assertFalse(NEW["signed_checks"](statement, RECIPE, POLICY)["SUBJECT"])
        statement = fixture()
        statement["predicateType"] = "wrong"
        definition = statement["predicate"]["buildDefinition"]
        definition["buildType"] = "wrong"
        definition["externalParameters"]["substitutions"] = {"USER": "wrong"}
        definition["externalParameters"]["buildConfig"] = signed_config({**RECIPE, "steps": []})
        definition["resolvedDependencies"][0]["digest"]["sha1"] = "0" * 40
        statement["predicate"]["runDetails"]["metadata"]["invocationId"] += "x"
        self.assertEqual(NEW["signed_checks"](statement, RECIPE, POLICY),
                         {"SCHEMA": False, "SUBJECT": True, "BUILDER": False, "JOB": False,
                          "MODE": False, "RECIPE": False, "SOURCE": False})

    def test_retained_manifest_and_envelope_reused_and_scan_presence_stops(self):
        manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "config": {"digest": "sha256:" + "a" * 64, "size": 123}}).encode()
        manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        prior_event = NEW["EVENT"]
        post_globals = POST["manifest_descriptor"].__globals__
        with tempfile.TemporaryDirectory() as tmp, patch.dict(NEW, CHILD=manifest_digest), \
                patch.dict(post_globals, CHILD=manifest_digest), patch.dict(POST, protected=lambda _: True):
            path = Path(tmp)

            def put(name, content):
                target = path / name
                target.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
                target.chmod(0o600)

            put("sanitized-report.json", {"schema": "oldx.task36.report.v1", "event_id": prior_event,
                                         "stage": "A3V_POST_BUILD", "origin": "ACTUAL_LOCAL", "status": "HOLD",
                                         "exit_code": 1, "phase": "SIGNED_PROVENANCE",
                                         "reason": "SIGNED_CHILD_SUBJECT_MISMATCH"})
            for phase in ("REGISTRY_MANIFEST", "SIGNED_PROVENANCE"):
                put("phase-" + phase + ".json", {"phase": phase, "digest": manifest_digest, "event": prior_event})
            put("manifest.json", manifest)
            put("provenance.json", b"retained")
            saved, descriptor, bundle = NEW["retained_evidence"](path, POLICY["bounded_read"])
            self.assertEqual((saved, bundle, descriptor["size"]), (manifest, b"retained", 123))
            put("manifest.json", manifest + b" ")
            with self.assertRaisesRegex(POST["Stop"], "REGISTRY_MANIFEST_UNVERIFIED"):
                NEW["retained_evidence"](path, POLICY["bounded_read"])
            put("gateway.syft.json", b"partial")
            with self.assertRaisesRegex(POST["Stop"], "PRIOR_VERIFICATION_OR_SCAN_EVIDENCE_PRESENT"):
                NEW["retained_evidence"](path, POLICY["bounded_read"])

    def test_authentication_and_all_checks_gate_custody_without_refetch(self):
        auth = Mock(side_effect=POLICY["Stop"]("DSSE_SIGNATURE_UNVERIFIED"))
        owner_tools = Mock(return_value=([], {}, {}, b"token"))
        custody = Mock(return_value={"scan": "finished"})
        refetch = Mock(side_effect=AssertionError("must reuse saved evidence"))
        record = Mock()
        with patch.dict(POST, load_policy=lambda: {**POLICY, "authenticated_statement": auth},
                        verify_journal=Mock(), owner_tools=owner_tools, verify_custody_and_scan=custody,
                        registry_manifest=refetch, evidence_call=refetch, evidence=record), \
                patch.dict(NEW, retained_evidence=Mock(return_value=(b"manifest", {}, b"{}"))), \
                patch.object(NEW["os"], "chdir"), patch.dict(NEW["os"].environ):
            run = NEW["continue_verification"]
            work, phase = Path("/synthetic"), Mock()
            with self.assertRaisesRegex(POLICY["Stop"], "DSSE_SIGNATURE_UNVERIFIED"):
                run(work, phase)
            auth.side_effect = None
            auth.return_value = {}
            with self.assertRaisesRegex(POST["Stop"], "SIGNED_CHECKS_FAILED_SCHEMA_SUBJECT_BUILDER_JOB_MODE_RECIPE_SOURCE"):
                run(work, phase)
            owner_tools.assert_not_called()
            custody.assert_not_called()
            auth.return_value = fixture()
            self.assertEqual(run(work, phase), {"scan": "finished"})
            auth.assert_called_with({}, POST["KEY"].read_bytes())
            custody.assert_called_once()
            refetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
