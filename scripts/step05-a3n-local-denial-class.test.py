"""A3N-only tests with synthetic payloads."""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("step05-a3n-local-denial-class.py")
SPEC = importlib.util.spec_from_file_location("a3n", SOURCE)
a3n = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3n)


def report(*values, severity="ERROR", payload="protoPayload"):
    return {"workflowLogs": [{"severity": severity, payload: {"metadata": list(values)}}]}


class DenialClassTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth_regex = a3n.pinned_reader()["A3K_AUTH"]

    def project(self, fixture):
        return a3n.classify(fixture, self.auth_regex)

    def test_token_minting_denial_wording(self):
        self.assertEqual(self.project(report("Permission denied while generating an OIDC ID token")),
                         "TOKEN_ACQUISITION_DENIAL_WORDING")

    def test_google_authentication_response_wording(self):
        self.assertEqual(self.project(report("The request was not authorized to invoke this service")),
                         "SERVICE_AUTHENTICATION_RESPONSE_WORDING")

    def test_invoker_permission_denial_wording(self):
        self.assertEqual(self.project(report("403: Permission 'run.routes.invoke' denied")),
                         "SERVICE_INVOCATION_DENIAL_WORDING")

    def test_ingress_requires_explicit_refusal_wording(self):
        self.assertEqual(self.project(report("Forbidden: request blocked by ingress policy",
                                             payload="jsonPayload")), "INGRESS_REFUSAL_WORDING")
        self.assertEqual(self.project(report("Forbidden; ingress settings were checked")),
                         "GENERIC_AUTHORIZATION_HINT")

    def test_http_response_wording_does_not_name_the_denial_layer(self):
        self.assertEqual(self.project(report("HTTP server responded with error code 403")),
                         "HTTP_AUTHORIZATION_RESPONSE_WORDING")

    def test_plain_forbidden_or_incidental_code_remains_generic(self):
        for wording in ("Forbidden", "attempt 403", "Permission denied; token available"):
            with self.subTest(wording=wording):
                self.assertEqual(self.project(report(wording)), "GENERIC_AUTHORIZATION_HINT")

    def test_conflicting_classes_are_not_ranked(self):
        self.assertEqual(self.project(report(
            "Permission denied while generating an ID token",
            "403: Permission 'run.routes.invoke' denied",
        )), "MULTIPLE_WORDING_CLASSES")

    def test_ignores_other_severity_payload_keys_and_numbers(self):
        fixtures = (
            report("Forbidden", severity="INFO"),
            report("Forbidden", payload="textPayload"),
            report({"forbidden": 403}),
        )
        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                self.assertEqual(self.project(fixture), "EXPECTED_ERROR_STRING_HINT_NOT_REPRODUCED")

    def test_dependency_hash_mismatch_stops(self):
        with patch.object(a3n, "A3M_SHA256", "0" * 64), self.assertRaises(ValueError):
            a3n.pinned_reader()

    def test_cli_prints_only_fixed_projection_or_stop(self):
        readers = (
            (lambda _: report("Forbidden private@example.test https://example.test secret"),
             0, "A3N_ERROR_WORDING_CLASS=GENERIC_AUTHORIZATION_HINT\n"
             "A3N_ROOT_CAUSE=INSUFFICIENT_EVIDENCE\n"),
            (lambda _: report("No hint"), 1,
             "A3N_STOP=EXPECTED_ERROR_STRING_HINT_NOT_REPRODUCED\n"),
        )
        for read, status, summary in readers:
            reader = {"REPORT": "synthetic", "read_report": read, "A3K_AUTH": self.auth_regex}
            with (patch.object(a3n, "pinned_reader", return_value=reader),
                  patch.object(a3n.sys, "argv", ["a3n", "--a3n-local-denial-class-only"]),
                  patch.object(a3n.os, "geteuid", return_value=0),
                  contextlib.redirect_stdout(io.StringIO()) as output):
                self.assertEqual(a3n.main(), status)
            self.assertEqual(output.getvalue(), summary)


if __name__ == "__main__":
    unittest.main()
