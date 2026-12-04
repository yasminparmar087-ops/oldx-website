"""Run only the new premarker regressions, with no network or Cloud calls."""
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().with_name("step05-a3v-frontend-recovery-owner-root-r2.py")
bridge = runpy.run_path(str(SOURCE))


def transformed():
    ns = {"__name__": "regression_fixture", "__file__": str(bridge["RUNNER"])}
    exec(compile(bridge["recovery_source"](), str(SOURCE), "exec"), ns)
    return ns


class PremarkerRegression(unittest.TestCase):
    def test_quota_header_is_sent_only_to_exact_authenticated_rest_endpoint(self):
        ns = transformed()
        trace = bridge["PreflightTrace"]()
        ns.update(trace_request=trace.request, trace_status=trace.status)
        statuses = iter((200, 403, 200))
        calls = []

        class Connection:
            def __init__(self, host, **_kwargs):
                self.host = host

            def request(self, method, path, body, headers):
                calls.append((self.host, method, path, headers))

            def getresponse(self):
                from unittest.mock import MagicMock
                response = MagicMock()
                response.__enter__.return_value = response
                response.status = next(statuses)
                response.read.return_value = b"{}"
                return response

            def close(self):
                pass

        api = ns["HTTP"]("synthetic")
        with patch("http.client.HTTPSConnection", Connection):
            api.raw("POST", bridge["TROUBLESHOOT_HOST"], bridge["TROUBLESHOOT_PATH"], b"{}")
            api.raw("POST", bridge["TROUBLESHOOT_HOST"], bridge["TROUBLESHOOT_PATH"], b"{}")
            api.raw("GET", "api.github.com", "/repos/example", auth=False)
        self.assertEqual([call[3].get("x-goog-user-project") for call in calls],
                         ["oldx-staging", "oldx-staging", None])
        self.assertNotIn("Authorization", calls[-1][3])
        self.assertEqual(trace.rest_ordinal, 2)

    def test_three_cli_checks_keep_exact_resource_and_quota_arguments(self):
        ns = transformed()
        trace = bridge["PreflightTrace"]()
        calls = []
        ns["capture"] = lambda argv, _env, _timeout: calls.append(argv) or b"CAN_ACCESS\n"
        checks = [
            (ns["BUILDER"], ns["PROJECT_RESOURCE"], "logging.logEntries.create"),
            (ns["SERVICE_AGENT"], "//iam.googleapis.com/projects/oldx-staging/serviceAccounts/" + ns["BUILDER"],
             "iam.serviceAccounts.getAccessToken"),
            (ns["SERVICE_AGENT"], ns["PROJECT_RESOURCE"], "containeranalysis.occurrences.create"),
        ]
        bridge["permissions"](ns, trace, checks)
        self.assertEqual(len(calls), 3)
        for argv, (principal, _, permission) in zip(calls, checks):
            self.assertIn("--billing-project=oldx-staging", argv)
            self.assertIn("--project=oldx-staging", argv)
            self.assertIn("--principal-email=" + principal, argv)
            self.assertIn("--permission=" + permission, argv)
        self.assertIn("//cloudresourcemanager.googleapis.com/projects/oldx-staging", calls[0])
        self.assertEqual(trace.details["checkOrdinal"], 7)

    def test_exact_regional_job_query_requires_empty_complete_response(self):
        ns = transformed()
        recipe = ns["decode"](ns["RECIPE"].read_bytes())
        calls = []

        def empty(method, host, path):
            calls.append((method, host, path))
            return 200, b"{}"

        bridge["require_no_recovery_build"](ns, SimpleNamespace(raw=empty), recipe)
        method, host, raw_path = calls.pop()
        url = urlsplit(raw_path)
        self.assertEqual((method, host, url.path), ("GET", "cloudbuild.googleapis.com", ns["BUILD_PATH"]))
        self.assertEqual(parse_qs(url.query), {
            "filter": ["tags='oldx-a3v-managed-gateway-frontend-recovery-once'"],
            "pageSize": ["1"], "fields": ["builds(id),nextPageToken"],
        })
        for reply in ((200, b'{"builds":[{"id":"occupied"}]}'), (200, b'{"nextPageToken":"more"}'),
                      (200, b'{"builds":null}'), (200, b""), (403, b"{}")):
            with self.subTest(reply=reply), self.assertRaisesRegex(ns["Stop"], "RECOVERY_JOB_PRESENT"):
                bridge["require_no_recovery_build"](ns, SimpleNamespace(raw=lambda *_: reply), recipe)

    def test_exact_job_and_tag_both_gate_marker_claim_and_post(self):
        ns = transformed()
        source = bridge["recovery_source"]()
        self.assertLess(source.index("require_no_recovery_build(api, recipe)"),
                        source.index('api.json("GET", "artifactregistry.googleapis.com", TAG_PATH)'))
        self.assertLess(source.index("preflight(api, recipe)", source.index("def main()")),
                        source.index("STATE.mkdir(mode=0o700)"))
        self.assertLess(source.index("STATE.mkdir(mode=0o700)"),
                        source.index("job, child = submit_once"))
        self.assertIn('need(status == 404, "TAG_OCCUPIED_OR_ABSENCE_UNVERIFIED")', source)
        self.assertEqual(ns["STATE"], bridge["STATE"])
        self.assertEqual(ns["APPROVAL"], "befa92e31f470d75938315eecfe7ecd1123f60ab")

    def test_premarker_report_persists_sanitized_attempt_and_leaves_marker_absent(self):
        ns = transformed()
        trace = bridge["PreflightTrace"]()
        trace.phase("BUILDER_REST_PERMISSION", 2)
        trace.status(403)
        report = bridge["report_premarker"]
        with tempfile.TemporaryDirectory() as tmp:
            marker, inbox = Path(tmp) / "marker", Path(tmp) / "diagnosis"
            with patch.dict(report.__globals__, STATE=marker, PREMARKER=inbox, protected=lambda _: True), \
                 patch("os.geteuid", return_value=0), \
                 patch("pathlib.Path.lstat") as lstat, \
                 patch.dict(report.__globals__, report=lambda *_: True):
                lstat.return_value = SimpleNamespace(st_mode=0o40700, st_uid=0)
                report(ns, trace)
            self.assertFalse(os.path.lexists(marker))
            receipt, = inbox.glob("*/preflight.json")
            data = json.loads(receipt.read_bytes())
            self.assertEqual(data, {"event_id": receipt.parent.name, "markerPresent": False,
                                    "phase": "BUILDER_REST_PERMISSION", "checkOrdinal": 2,
                                    "httpStatus": 403, "status": "HOLD"})
            marker.mkdir()
            with patch.dict(report.__globals__, STATE=marker, PREMARKER=inbox):
                report(ns, trace)
            self.assertEqual(list(inbox.glob("*/preflight.json")), [receipt])


if __name__ == "__main__":
    unittest.main()
