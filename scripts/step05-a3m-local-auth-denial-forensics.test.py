"""Focused A3M tests with synthetic receipts only."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("step05-a3m-local-auth-denial-forensics.py")
SPEC = importlib.util.spec_from_file_location("a3m", SOURCE)
a3m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3m)


def receipt(info=None, error=None):
    return {
        "schema": "bajuto.step05.a3k.readonly.v1",
        "project": "oldx-staging",
        "executionId": "synthetic-id",
        "cloudWrites": 0,
        "iamWrites": 0,
        "gatewayHealthRequestLogs": [],
        "workflowLogs": [
            {
                "severity": severity,
                "resource": {"type": "workflows.googleapis.com/Workflow"},
                "labels": {"workflows.googleapis.com/execution_id": "synthetic-id"},
                payload_name: payload or {},
            }
            for severity, payload_name, payload in (
                ("INFO", "jsonPayload", info), ("ERROR", "protoPayload", error)
            )
        ],
    }


def project(report):
    return "\n".join(a3m.summarize(a3m.validate_report(report)))


class ForensicsTests(unittest.TestCase):
    def test_info_key_can_drive_aggregate_without_error(self):
        output = project(receipt(info={"permissionDenied": False}))
        self.assertIn("A3M_A3K_AGGREGATE_REPRODUCED=YES", output)
        self.assertIn("A3M_A3K_HINT_SEVERITIES=INFO\n", output)
        self.assertIn("A3M_LOG_1_A3K_MATCH_KINDS=KEY", output)
        self.assertIn("A3M_LOG_2_A3K_HINT=NO", output)
        self.assertIn("A3M_DENIAL_EVIDENCE=INSUFFICIENT_EVIDENCE", output)

    def test_unknown_parent_and_numeric_value_are_missed_by_a3l(self):
        output = project(receipt(error={"metadata": [{"statusCode": 403,
                                                       "permission": "run.routes.invoke"}]}))
        self.assertIn("A3M_A3K_HINT_SEVERITIES=ERROR\n", output)
        self.assertIn("A3M_LOG_2_A3K_MATCH_KINDS=NUMBER", output)
        self.assertIn("A3M_LOG_2_EXPLICIT_HTTP_CODES=403", output)
        self.assertIn("A3M_LOG_2_A3L_DENIAL_SIGNAL=NO", output)
        self.assertIn("A3M_LOG_2_PERMISSION_MENTIONS=run.routes.invoke", output)
        self.assertIn("A3M_DENIAL_EVIDENCE=EXPLICIT_ERROR_ENTRY_DENIAL_SIGNAL", output)
        self.assertIn("A3M_ROOT_CAUSE=INSUFFICIENT_EVIDENCE", output)

    def test_regex_difference_on_same_selected_value(self):
        output = project(receipt(error={"message": "not/authorized"}))
        self.assertIn("A3M_LOG_2_A3K_REGEX_ON_A3L_SELECTION=YES", output)
        self.assertIn("A3M_LOG_2_A3L_DENIAL_SIGNAL=NO", output)

    def test_info_and_error_both_match_but_incidental_numbers_stay_hints(self):
        output = project(receipt(info={"message": "Forbidden"}, error={"attempt": 403}))
        self.assertIn("A3M_A3K_HINT_SEVERITIES=ERROR,INFO", output)
        self.assertIn("A3M_LOG_2_EXPLICIT_HTTP_CODES=NONE_OBSERVED", output)
        self.assertIn("A3M_DENIAL_EVIDENCE=INSUFFICIENT_EVIDENCE", output)

    def test_named_error_code_in_nested_structured_payload(self):
        output = project(receipt(error={"metadata": {"error": {"status": "PERMISSION_DENIED"}}}))
        self.assertIn("A3M_LOG_2_EXPLICIT_ERROR_CODES=PERMISSION_DENIED", output)
        self.assertIn("A3M_LOG_2_A3L_DENIAL_SIGNAL=NO", output)

    def test_no_hint_and_no_raw_content_in_output(self):
        output = project(receipt(error={"secret_key": "owner@example.test https://example.test secret"}))
        self.assertIn("A3M_A3K_AGGREGATE_REPRODUCED=NO", output)
        for private in ("secret", "example.test", "synthetic-id", "oldx-staging"):
            self.assertNotIn(private, output)

    def test_schema_scope_and_write_counters(self):
        for key, value in (("project", "wrong"), ("schema", "wrong"),
                           ("cloudWrites", False), ("iamWrites", 1), ("executionId", "wrong")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                a3m.validate_report(dict(receipt(), **{key: value}))

    def test_local_file_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic"
            path.write_text(json.dumps(receipt()))
            path.chmod(0o600)
            original_fstat = os.fstat

            def root_fstat(fd):
                result = original_fstat(fd)
                return SimpleNamespace(st_uid=0, st_mode=result.st_mode, st_size=result.st_size,
                                       st_mtime_ns=result.st_mtime_ns, st_ctime_ns=result.st_ctime_ns)

            with patch.object(a3m.os, "fstat", side_effect=root_fstat):
                self.assertEqual(a3m.read_report(path), receipt())
                with patch.object(a3m, "MAX_BYTES", 8), self.assertRaises(ValueError):
                    a3m.read_report(path)
                link = path.with_name("link")
                link.symlink_to(path)
                with self.assertRaises(OSError):
                    a3m.read_report(link)
                path.chmod(0o640)
                with self.assertRaises(ValueError):
                    a3m.read_report(path)
                path.chmod(0o600)
                path.write_text('{"duplicate":"private","duplicate":"private"}')
                with self.assertRaises(ValueError):
                    a3m.read_report(path)
            with patch.object(a3m.os, "fstat", return_value=SimpleNamespace(
                st_mode=path.stat().st_mode, st_uid=1234
            )), self.assertRaises(ValueError):
                a3m.read_report(path)

    def test_cli_failure_emits_static_label_only(self):
        with (patch.object(a3m.sys, "argv", ["a3m", "--a3m-local-forensics-only"]),
              patch.object(a3m.os, "geteuid", return_value=0),
              patch.object(a3m, "read_report", side_effect=ValueError("PRIVATE_SENTINEL")),
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(a3m.main(), 1)
        self.assertEqual(output.getvalue(), "A3M_STOP=LOCAL_EVIDENCE_INVALID_OR_UNAVAILABLE\n")


if __name__ == "__main__":
    unittest.main()
