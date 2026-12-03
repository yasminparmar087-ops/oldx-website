"""A3O tests. All responses and credentials are synthetic."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit
import warnings

SOURCE = Path(__file__).with_name("step05-a3o-historical-token-audit-once.py")
SPEC = importlib.util.spec_from_file_location("a3o", SOURCE)
a3o = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3o)
TOKEN = "synthetic-test-access-token"


def entry(code):
    return {"protoPayload": {"status": {"code": code}}}


class AuditTests(unittest.TestCase):
    def test_exact_request_and_one_page(self):
        with patch.object(a3o.http.client, "HTTPSConnection") as connect:
            connection = connect.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"nextPageToken":"private-page-token"}'
            outcome = a3o.summarize(a3o.list_once(TOKEN))
            connect.assert_called_once_with("logging.googleapis.com", timeout=20)
            connection.request.assert_called_once()
            connection.getresponse.assert_called_once()
            connection.close.assert_called_once()
            method, path = connection.request.call_args.args
            self.assertEqual(method, "POST")
            parsed = urlsplit(path)
            self.assertEqual(parsed.path, "/v2/entries:list")
            self.assertEqual(parse_qs(parsed.query), {"fields": [
                "nextPageToken,entries(protoPayload(status(code),authorizationInfo(permission,granted)))"
            ]})
            request = json.loads(connection.request.call_args.kwargs["body"])
            self.assertEqual(set(request), {"resourceNames", "filter", "pageSize"})
            self.assertEqual(request["resourceNames"], ["projects/oldx-staging"])
            self.assertEqual(request["pageSize"], 10)
            self.assertEqual(request["filter"], '''log_id("cloudaudit.googleapis.com/data_access")
protoPayload.serviceName="iamcredentials.googleapis.com"
protoPayload.methodName="GenerateIdToken"
timestamp >= "2026-12-03T14:15:00Z"
timestamp < "2026-12-03T14:55:00Z"
protoPayload.authenticationInfo.principalEmail="service-38472235077@gcp-sa-workflows.iam.gserviceaccount.com"
(
  protoPayload.resourceName="projects/-/serviceAccounts/oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com"
  OR protoPayload.resourceName="projects/oldx-staging/serviceAccounts/oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com"
  OR protoPayload.request.name="projects/-/serviceAccounts/oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com"
  OR resource.labels.email_id="oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com"
)''')
            self.assertEqual(connection.request.call_args.kwargs["headers"]["Authorization"],
                             "Bearer " + TOKEN)
            self.assertIn("A3O_RESULT=AMBIGUOUS_OR_INCOMPLETE", outcome)
            self.assertIn("A3O_PAGINATION_PRESENT=YES", outcome)
            self.assertNotIn("private-page-token", "\n".join(outcome))

    def test_redirect_denial_and_throttle_do_not_read_or_retry(self):
        for status in (302, 403, 429, 503):
            with self.subTest(status=status), patch.object(a3o.http.client, "HTTPSConnection") as connect:
                connection = connect.return_value
                response = connection.getresponse.return_value.__enter__.return_value
                response.status = status
                with self.assertRaises(ValueError):
                    a3o.list_once(TOKEN)
                response.read.assert_not_called()
                connection.request.assert_called_once()
                connection.close.assert_called_once()

    def test_timeout_and_oversized_response_do_not_retry(self):
        with patch.object(a3o.http.client, "HTTPSConnection") as connect:
            connection = connect.return_value
            connection.getresponse.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                a3o.list_once(TOKEN)
            connection.request.assert_called_once()
            connection.reset_mock(side_effect=True)
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b"x" * (a3o.MAX_BYTES + 1)
            with self.assertRaises(ValueError):
                a3o.list_once(TOKEN)
            response.read.assert_called_once_with(a3o.MAX_BYTES + 1)
            connection.request.assert_called_once()

    def test_outcome_categories(self):
        for page, result in (
            ({}, "NO_VISIBLE_MATCH"),
            ({"entries": [entry(7)]}, "DENIED"),
            ({"entries": [entry(0)]}, "SUCCEEDED"),
            ({"entries": [{}]}, "AMBIGUOUS_OR_INCOMPLETE"),
            ({"entries": [entry(7), entry(0)]}, "AMBIGUOUS_OR_INCOMPLETE"),
            ({"entries": [entry(16)]}, "AMBIGUOUS_OR_INCOMPLETE"),
            ({"entries": [entry(False)]}, "AMBIGUOUS_OR_INCOMPLETE"),
        ):
            with self.subTest(result=result, page=page):
                self.assertEqual(a3o.summarize(page)[-1], "A3O_RESULT=" + result)

    def test_conflicting_authorization_record_is_unknown(self):
        row = entry(0)
        row["protoPayload"]["authorizationInfo"] = [
            {"permission": "iam.serviceAccounts.getOpenIdToken", "granted": False}
        ]
        self.assertIn("A3O_UNKNOWN=1", a3o.summarize({"entries": [row]}))

    def test_shape_page_limit_and_duplicate_keys(self):
        for page in ({"entries": [entry(0)] * 11}, {"entries": None},
                     {"nextPageToken": 1}, {"unexpected": "private"}):
            with self.subTest(page=page), self.assertRaises(ValueError):
                a3o.summarize(page)
        with self.assertRaises(ValueError):
            a3o.unique_object([("entries", []), ("entries", [])])

    def test_hidden_prompt_fails_closed_on_echo_warning(self):
        def echo_fallback(_):
            warnings.warn("synthetic warning", a3o.getpass.GetPassWarning)
            self.fail("must stop before echo-capable input")

        with patch.object(a3o.getpass, "getpass", side_effect=echo_fallback):
            with self.assertRaises(a3o.getpass.GetPassWarning):
                a3o.access_token()
        with patch.object(a3o.getpass, "getpass", return_value=TOKEN + "\nInjected"):
            with self.assertRaises(ValueError):
                a3o.access_token()

    def test_marker_is_exclusive_and_preserves_existing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "new-marker"
            a3o.claim_marker(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            path.write_text("synthetic historical marker")
            with self.assertRaises(FileExistsError):
                a3o.claim_marker(path)
            self.assertEqual(path.read_text(), "synthetic historical marker")
            link = path.with_name("link")
            link.symlink_to(path)
            with self.assertRaises(FileExistsError):
                a3o.claim_marker(link)

    def test_root_and_approval_before_auth_or_marker(self):
        for uid, args in ((0, []), (1000, [a3o.APPROVAL])):
            with (patch.object(a3o.os, "geteuid", return_value=uid),
                  patch.object(a3o.sys, "argv", ["a3o", *args]),
                  patch.object(a3o, "access_token") as auth,
                  patch.object(a3o, "claim_marker") as claim,
                  patch.object(a3o, "list_once") as request,
                  contextlib.redirect_stdout(io.StringIO()) as output):
                self.assertEqual(a3o.main(), 1)
                self.assertIn("A3O_STOP=ROOT_AND_EXACT_OWNER_APPROVAL_REQUIRED", output.getvalue())
                auth.assert_not_called()
                claim.assert_not_called()
                request.assert_not_called()

    def test_marker_before_request_and_failure_outputs_only_static_category(self):
        calls = MagicMock()
        calls.auth.return_value = TOKEN
        calls.request.side_effect = ValueError("private@example.test secret payload")
        with (patch.object(a3o.os, "geteuid", return_value=0),
              patch.object(a3o.sys, "argv", ["a3o", a3o.APPROVAL]),
              patch.object(a3o, "access_token", calls.auth),
              patch.object(a3o, "claim_marker", calls.claim),
              patch.object(a3o, "list_once", calls.request),
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(a3o.main(), 1)
            self.assertEqual(output.getvalue(), "A3O_RESULT=READ_UNAVAILABLE\n")
            calls.claim.side_effect = FileExistsError
            self.assertEqual(a3o.main(), 1)
        self.assertEqual([call[0] for call in calls.mock_calls],
                         ["auth", "claim", "request", "auth", "claim"])


if __name__ == "__main__":
    unittest.main()
