"""Focused route and release gate tests using only synthetic deployment data."""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).with_name("step05-a3v-private-off-health-once.py")
SPEC = importlib.util.spec_from_file_location("a3v", SOURCE)
a3v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3v)
ROOT = "https://oldx-c2-gateway-h2ah-synthetic-el.a.run.app"
PRIOR = ("synthetic-uid", "1", "oldx-c2-gateway-h2ah-old", ROOT)
REVISION = "oldx-c2-gateway-h2ah-new"


def release(helpers):
    return {
        "schema": "oldx.step05.a3v.gateway-release-accepted.v1",
        "project": helpers["PROJECT"], "region": helpers["REGION"],
        "gatewayName": helpers["SERVICE_NAME"], "serverSha256": a3v.SERVER_SHA256,
        "platform": "linux/amd64", "startupPath": "/health", "uid": PRIOR[0],
        "generation": "2", "readyRevision": REVISION,
        "securityDisposition": "OWNER_ACCEPTED_EXACT_DIGEST",
        "provenance": "INDEPENDENTLY_VERIFIED_EXACT_DIGEST",
        "deployment": "OWNER_VERIFIED_PRIVATE_OFF", "sourceCommit": "a" * 40,
        "securityEvidenceSha256": "b" * 64, "provenanceEvidenceSha256": "c" * 64,
        "image": helpers["IMAGE"].rsplit(":", 1)[0] + ":" + "d" * 64,
    }


class HealthRunnerTests(unittest.TestCase):
    def setUp(self):
        self.helpers = a3v.load_baseline()
        self.receipt = release(self.helpers)

    def test_pinned_baseline_and_changed_server_bytes(self):
        server = SOURCE.parent.parent / "functions/staging-marketplace/four-role/server.mjs"
        self.assertEqual(a3v.hashlib.sha256(server.read_bytes()).hexdigest(), a3v.SERVER_SHA256)
        with patch.object(a3v, "BASELINE_SHA256", "0" * 64), self.assertRaises(ValueError):
            a3v.load_baseline()

    def test_new_scope_isolation_and_exact_health_paths(self):
        old = self.helpers
        new = a3v.load_baseline()
        image, inventory = a3v.release_inventory(self.receipt, PRIOR, new)
        a3v.configure_attempt(new, image)
        attempt = new["Attempt"](Mock(), Mock(), inventory, owner_tag="synthetic")
        self.assertEqual(attempt.source.count("call: http.get"), 1)
        self.assertIn(f'url: "{ROOT}/health"', attempt.source)
        self.assertIn(f'audience: "{ROOT}"', attempt.source)
        self.assertNotIn("/healthz", attempt.source)
        self.assertNotIn("retry:", attempt.source)
        condition = new["temporary_condition"](ROOT, 1800000000, "synthetic")
        self.assertIn("request.path == '/health'", condition["expression"])
        self.assertIn("request.time < timestamp(", condition["expression"])
        self.assertEqual(condition["title"], "a3v-health-synthetic")
        self.assertEqual(new["IMAGE"], image)
        self.assertEqual(new["PROPAGATION_SECONDS"], 480)
        self.assertNotEqual(new["WF_NAME"], old["WF_NAME"])
        self.assertNotEqual(a3v.MARKER, old["MARKER"])
        self.assertNotEqual(a3v.APPROVAL, old["APPROVAL"])
        self.assertNotEqual(a3v.JOURNAL, old["JOURNAL"])
        self.assertTrue(new["valid_execution_name"](new["WF_NAME"] + "/executions/test"))
        self.assertFalse(new["valid_execution_name"](old["WF_NAME"] + "/executions/test"))
        self.assertIn("/healthz", old["workflow_source"](ROOT))

    def test_reject_stale_or_unaccepted_release(self):
        for key, value in (("image", self.helpers["IMAGE"]), ("generation", "1"),
                           ("readyRevision", PRIOR[2]), ("uid", "other"),
                           ("startupPath", "/healthz"), ("serverSha256", "0" * 64),
                           ("sourceCommit", "main"), ("platform", "linux/arm64"),
                           ("securityDisposition", "PENDING"), ("provenance", "PENDING")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                a3v.release_inventory({**self.receipt, key: value}, PRIOR, self.helpers)

    def test_startup_path_guard_applies_to_existing_gateway_validator(self):
        gateway = {"template": {"containers": [{"startupProbe": {
            "httpGet": {"path": "/healthz", "port": 8080}
        }}]}}
        baseline = Mock(return_value=gateway)
        self.helpers["gateway_snapshot"] = baseline
        a3v.configure_attempt(self.helpers, self.receipt["image"])
        check = self.helpers["gateway_snapshot"]
        with self.assertRaisesRegex(self.helpers["Stop"], "A3V_STARTUP_PROBE_MISMATCH"):
            check(gateway, PRIOR)
        gateway["template"]["containers"][0]["startupProbe"]["httpGet"]["path"] = "/health"
        self.assertIs(check(gateway, PRIOR), gateway)
        baseline.assert_called_with(gateway, PRIOR)

    def test_missing_release_pin_prevents_baseline_and_auth(self):
        with (patch.object(a3v.os, "geteuid", return_value=0),
              patch.object(a3v.sys, "argv", ["runner", a3v.APPROVAL, a3v.EXCLUSIVE]),
              patch.object(a3v, "load_baseline") as load,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(a3v.main(), 1)
        load.assert_not_called()
        self.assertIn("RELEASE_PIN_REQUIRED", output.getvalue())

    def test_rejected_release_prevents_credentials_and_marker(self):
        self.helpers["read_inventory"] = Mock(return_value=PRIOR)
        self.helpers["access_token"] = Mock()
        self.helpers["claim_marker"] = Mock()
        with (patch.object(a3v.os, "geteuid", return_value=0),
              patch.object(a3v.os, "umask"),
              patch.object(a3v.os.path, "lexists", return_value=False),
              patch.object(a3v.sys, "argv", ["runner", a3v.APPROVAL, a3v.EXCLUSIVE,
                                           a3v.RECEIPT_PIN + "a" * 64]),
              patch.object(a3v, "load_baseline", return_value=self.helpers),
              patch.object(a3v, "read_release", return_value={**self.receipt, "deployment": "PENDING"}),
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(a3v.main(), 1)
        self.helpers["access_token"].assert_not_called()
        self.helpers["claim_marker"].assert_not_called()
        self.assertEqual(output.getvalue(), "A3V_STOP=LOCAL_PREFLIGHT_OR_AUTH_UNAVAILABLE\n")


if __name__ == "__main__":
    unittest.main()
