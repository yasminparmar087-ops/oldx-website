"""Focused A3U tests with only synthetic transport and evidence."""

import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).with_name("step05-a3u-gateway-two-reads-once.py")
SPEC = importlib.util.spec_from_file_location("a3u", SOURCE)
a3u = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3u)
UTIL = a3u.load_baseline()
ROOT = "https://oldx-c2-gateway-h2ah-synthetic-el.a.run.app"
REVISION = "oldx-c2-gateway-h2ah-synthetic"
INVENTORY = ("synthetic-uid", "1", REVISION, ROOT)


def ready_gateway():
    return {
        "name": UTIL["SERVICE_NAME"], "uid": INVENTORY[0], "uri": ROOT,
        "generation": "1", "observedGeneration": "1", "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
        "terminalCondition": {"type": "Ready", "state": "CONDITION_SUCCEEDED"},
        "latestReadyRevision": REVISION, "latestCreatedRevision": REVISION,
        "trafficStatuses": [{"revision": REVISION, "percent": 100}],
        "template": {"serviceAccount": UTIL["GATEWAY_SA"], "containers": [{"image": UTIL["IMAGE"]}]},
    }


class DiagnosticsTests(unittest.TestCase):
    def test_two_exact_requests_and_no_followup_on_next_page(self):
        transport = Mock(side_effect=[(200, {"nextPageToken": "private-page-token"}),
                                      (200, ready_gateway())])
        journal = Mock()
        result = a3u.run_reads(transport, journal, UTIL, INVENTORY)
        self.assertEqual(transport.call_count, 2)
        logging, service = [call.args for call in transport.call_args_list]
        self.assertEqual(logging[:2], ("POST", "logging.googleapis.com"))
        self.assertEqual(urlsplit(logging[2]).path, "/v2/entries:list")
        self.assertEqual(parse_qs(urlsplit(logging[2]).query), {
            "fields": ["entries(httpRequest(status)),nextPageToken"]
        })
        self.assertEqual(logging[3], {
            "resourceNames": ["projects/oldx-staging"], "pageSize": 20,
            "filter": '\n'.join((
                'log_id("run.googleapis.com/requests")',
                'resource.type="cloud_run_revision"',
                'resource.labels.project_id="oldx-staging"',
                'resource.labels.location="asia-south1"',
                'resource.labels.service_name="oldx-c2-gateway-h2ah"',
                'timestamp >= "2026-12-03T16:15:00Z"',
                'timestamp < "2026-12-03T16:35:00Z"',
                'httpRequest.requestMethod="GET"',
                f'httpRequest.requestUrl="{ROOT}/healthz"',
            )),
        })
        self.assertEqual(service[:2], ("GET", "run.googleapis.com"))
        self.assertEqual(urlsplit(service[2]).path,
                         "/v2/projects/oldx-staging/locations/asia-south1/services/oldx-c2-gateway-h2ah")
        self.assertIsNone(service[3])
        self.assertEqual((logging[4], service[4]), (15, 15))
        self.assertEqual(result["LOG_READ"], "PAGE_INCOMPLETE")
        self.assertEqual(result["LOG_PAGINATION_PRESENT"], "YES")
        self.assertEqual(result["SERVICE_READ"], "COMPLETE")
        self.assertNotIn("private-page-token", str(journal.mock_calls))
        self.assertNotIn(ROOT, str(journal.mock_calls))

    def test_counts_classify_only_valid_status_values(self):
        summary = a3u.log_summary({"entries": [
            {"httpRequest": {"status": 404, "requestUrl": "private-url"}},
            {"httpRequest": {"status": 200}},
            {"httpRequest": {"status": 403}},
            {"httpRequest": {"status": False}},
            {},
        ]})
        self.assertEqual(summary["LOG_MATCHES"], 5)
        for suffix in ("HTTP_404", "HTTP_2XX", "OTHER_HTTP"):
            self.assertEqual(summary["LOG_" + suffix], 1)
        self.assertEqual(summary["LOG_STATUS_UNKNOWN"], 2)
        self.assertNotIn("private-url", str(summary))

    def test_empty_and_malformed_pages_are_distinct(self):
        self.assertEqual(a3u.log_summary({})["LOG_READ"], "NO_VISIBLE_MATCH")
        for page in ({"entries": [{}] * 21}, {"entries": [None]}, {"nextPageToken": True},
                     {"unexpected": "private"}):
            with self.subTest(page=page), self.assertRaises(ValueError):
                a3u.log_summary(page)

    def test_current_gateway_reports_matches_without_metadata_values(self):
        summary = a3u.service_summary(ready_gateway(), UTIL, INVENTORY)
        self.assertEqual(summary["DEFAULT_URL"], "ENABLED_MATCH")
        self.assertTrue(all(value == "MATCH" for key, value in summary.items()
                            if key not in ("SERVICE_READ", "DEFAULT_URL")))
        self.assertNotIn(ROOT, str(summary))
        self.assertNotIn(REVISION, str(summary))

    def test_disabled_default_url_and_config_drift_are_independent(self):
        gateway = ready_gateway()
        gateway.update(defaultUriDisabled=True, ingress="INGRESS_TRAFFIC_ALL", uid="different",
                       latestReadyRevision="different", observedGeneration="2")
        gateway["template"] = {"serviceAccount": "private-other@example.test",
                               "containers": [{"image": "different"}]}
        summary = a3u.service_summary(gateway, UTIL, INVENTORY)
        self.assertEqual(summary["DEFAULT_URL"], "DISABLED")
        for key in ("INGRESS_INTERNAL_ONLY", "SERVICE_UID", "RUNTIME_IDENTITY", "READY",
                    "READY_REVISION", "PINNED_IMAGE"):
            self.assertEqual(summary[key], "MISMATCH_OR_UNKNOWN")
        self.assertNotIn("private-other", str(summary))

    def test_absent_uri_or_wrong_service_is_not_reported_as_a_match(self):
        gateway = ready_gateway()
        gateway.pop("uri")
        self.assertEqual(a3u.service_summary(gateway, UTIL, INVENTORY)["DEFAULT_URL"],
                         "UNKNOWN_OR_MISMATCH")
        gateway["name"] = "different"
        self.assertEqual(a3u.service_summary(gateway, UTIL, INVENTORY),
                         {"SERVICE_READ": "RESPONSE_IDENTITY_MISMATCH"})

    def test_requests_are_independent_on_timeout_or_http_failure(self):
        transport = Mock(side_effect=[UTIL["Stop"]("private-error"), (403, {})])
        journal = Mock()
        summary = a3u.run_reads(transport, journal, UTIL, INVENTORY)
        self.assertEqual(transport.call_count, 2)
        self.assertEqual(summary, {"LOG_READ": "TRANSPORT_OR_RESPONSE_UNAVAILABLE",
                                  "SERVICE_READ": "AUTH_OR_PERMISSION_UNAVAILABLE"})
        self.assertNotIn("private-error", str(journal.mock_calls))

    def test_journal_intent_failure_prevents_request(self):
        journal = Mock()
        journal.record.side_effect = UTIL["Stop"]("JOURNAL_UNAVAILABLE")
        transport = Mock()
        with self.assertRaises(UTIL["Stop"]):
            a3u.run_reads(transport, journal, UTIL, INVENTORY)
        transport.assert_not_called()

    def test_invalid_inventory_uri_cannot_enter_filter(self):
        with self.assertRaises(UTIL["Stop"]):
            a3u.logging_body(UTIL, (*INVENTORY[:3], ROOT + '"/healthz'))

    def test_baseline_hash_mismatch_fails_closed(self):
        with patch.object(a3u, "BASELINE_SHA256", "0" * 64), self.assertRaises(ValueError):
            a3u.load_baseline()

    def test_consumed_marker_prevents_inventory_and_auth(self):
        with (patch.object(a3u.sys, "argv", ["runner", a3u.APPROVAL]),
              patch.object(a3u.os, "geteuid", return_value=0),
              patch.object(a3u.os, "umask"),
              patch.object(a3u.os.path, "lexists", return_value=True),
              patch.object(a3u, "load_baseline") as load,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(a3u.main(), 1)
        self.assertEqual(output.getvalue(), "A3U_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS\n")
        load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
