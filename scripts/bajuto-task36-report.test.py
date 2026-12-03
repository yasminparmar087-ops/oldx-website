"""New Task 36 reporting tests. No GitHub or owner commands execute."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "task36", Path(__file__).with_name("bajuto-task36-report.py")
)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)
EVENT = "12345678-1234-4123-8123-123456789abc"
RECEIPT = {"schema": "oldx.task36.report.v1", "event_id": EVENT,
           "stage": "TASK36_REPORTING_SMOKE", "origin": "ACTUAL_LOCAL",
           "status": "PASS", "exit_code": 0}


class ReportingTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.outbox = Path(temp) / "state" / "outbox"
        self.enterContext(report.locked_outbox(self.outbox))
        self.path = self.outbox / (EVENT + ".json")

    def successful_api(self):
        return Mock(side_effect=[b"synthetic-user\n", json.dumps(
            {"id": 17, "body": report.comment(RECEIPT), "user": {"login": "synthetic-user"}}
        ).encode()])

    def test_valid_publish_transitions_to_sent(self):
        api = self.successful_api()
        self.assertEqual(report.handle(self.path, report.validate(RECEIPT), api, reconcile=False), "SENT")
        self.assertEqual(report.read(self.path, EVENT), ("SENT", RECEIPT))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        args, body = api.call_args.args
        self.assertEqual(args[:6], ["api", "--hostname", "github.com", "--method", "POST", report.ISSUE])
        self.assertEqual(json.loads(body), {"body": report.comment(RECEIPT)})

    def test_arbitrary_and_secret_fields_rejected(self):
        for receipt in ({"command": "sudo anything"}, {**RECEIPT, "token": "synthetic"},
                        {**RECEIPT, "stage": "arbitrary"}, {**RECEIPT, "status": "pass"},
                        {**RECEIPT, "origin": "MOCKED"}, {**RECEIPT, "exit_code": False},
                        {**RECEIPT, "exit_code": 1}, {**RECEIPT, "event_id": "../../root"}):
            with self.subTest(receipt=receipt), self.assertRaises(ValueError):
                report.validate(receipt)
        with self.assertRaises(ValueError):
            report.decode('{"stage":"first","stage":"duplicate"}')

    def test_oversized_cli_input_rejected_before_outbox_or_gh(self):
        with (patch.object(report.os, "geteuid", return_value=1001),
              patch.object(report.os, "umask"),
              patch.object(report.sys, "argv", ["report", "publish"]),
              patch.object(report.sys, "stdin", Mock(buffer=io.BytesIO(b"x" * (report.LIMIT + 1)))),
              patch.object(report, "locked_outbox") as lock, patch.object(report, "gh") as gh,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(report.main(), 1)
        self.assertIn("LOCAL_INPUT_OR_OUTBOX_UNAVAILABLE", output.getvalue())
        lock.assert_not_called()
        gh.assert_not_called()

    def test_duplicate_and_conflicting_event_do_not_call_api(self):
        report.handle(self.path, RECEIPT, self.successful_api(), reconcile=False)
        api = Mock()
        self.assertEqual(report.handle(self.path, RECEIPT, api, reconcile=False), "ALREADY_SENT")
        other = {**RECEIPT, "stage": "A3V_STAGE1"}
        self.assertEqual(report.handle(self.path, other, api, reconcile=False), "EVENT_CONFLICT")
        api.assert_not_called()

    def test_no_auth_leaves_pending_without_post(self):
        api = Mock(return_value=None)
        self.assertEqual(report.handle(self.path, RECEIPT, api, reconcile=False), "PENDING_AUTH_UNAVAILABLE")
        self.assertEqual(report.read(self.path, EVENT), ("PENDING", RECEIPT))
        api.assert_called_once()
        self.assertEqual(report.handle(self.path, None, api, reconcile=True), "PENDING_NOT_SUBMITTED")

    def test_post_failure_is_durable_unknown_before_send(self):
        def api(args, payload=None):
            if "POST" in args:
                self.assertEqual(report.read(self.path, EVENT), ("UNKNOWN", RECEIPT))
                return None
            return b"synthetic-user\n"

        self.assertEqual(report.handle(self.path, RECEIPT, api, reconcile=False),
                         "UNKNOWN_RECONCILIATION_REQUIRED")
        self.assertEqual(report.read(self.path, EVENT), ("UNKNOWN", RECEIPT))
        retry = Mock()
        self.assertEqual(report.handle(self.path, RECEIPT, retry, reconcile=False),
                         "UNKNOWN_RECONCILIATION_REQUIRED")
        retry.assert_not_called()

    def test_reconcile_requires_unique_exact_body_and_reporter_without_repost(self):
        report.save(self.path, "UNKNOWN", RECEIPT)
        for result in (None, b"", b"12\n34\n"):
            api = Mock(side_effect=[b"synthetic-user\n", result])
            self.assertEqual(report.handle(self.path, None, api, reconcile=True),
                             "UNKNOWN_NO_UNIQUE_CONFIRMATION")
            self.assertEqual(report.read(self.path, EVENT)[0], "UNKNOWN")
        api = Mock(side_effect=[b"synthetic-user\n", b"17\n"])
        self.assertEqual(report.handle(self.path, None, api, reconcile=True), "RECONCILED_SENT")
        args = api.call_args.args[0]
        self.assertNotIn("POST", args)
        self.assertIn(json.dumps(report.comment(RECEIPT)), args[-1])
        self.assertIn('"synthetic-user"', args[-1])
        self.assertEqual(report.read(self.path, EVENT)[0], "SENT")

    def test_gh_subprocess_is_fixed_non_shell_and_ignores_token_override(self):
        result = Mock(returncode=1, stdout=b"private-synthetic")
        with (patch.dict(report.os.environ, {"GH_TOKEN": "synthetic", "GH_DEBUG": "api"}),
              patch.object(report.subprocess, "run", return_value=result) as run):
            self.assertIsNone(report.gh(["api", "--hostname", "github.com", "user"]))
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/gh")
        self.assertIs(run.call_args.kwargs["shell"], False)
        self.assertNotIn("GH_TOKEN", run.call_args.kwargs["env"])
        self.assertNotIn("GH_DEBUG", run.call_args.kwargs["env"])


if __name__ == "__main__":
    unittest.main()
