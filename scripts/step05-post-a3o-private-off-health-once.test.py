"""Focused post-A3O tests with synthetic data and no network or owner files."""

import contextlib
import copy
from email.utils import formatdate
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "post_a3o", Path(__file__).with_name("step05-post-a3o-private-off-health-once.py")
)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)

ROOT = "https://oldx-c2-gateway-h2ah-synthetic-el.a.run.app"
REVISION = "oldx-c2-gateway-h2ah-00001-fake"
INVENTORY = ("synthetic-gateway-uid", "1", REVISION, ROOT)
EXEC_NAME = runner.WF_NAME + "/executions/synthetic-execution"
CREATE_OPERATION = runner.LOCATION + "/operations/synthetic-create"
DELETE_OPERATION = runner.LOCATION + "/operations/synthetic-delete"
SUCCESS_BODY = {"code": 200, "body": {"ok": True, "role": "gateway",
                                    "state": "OFF", "productReady": False}}


def gateway():
    return {
        "name": runner.SERVICE_NAME, "uid": INVENTORY[0], "generation": "1",
        "observedGeneration": "1", "latestReadyRevision": REVISION,
        "latestCreatedRevision": REVISION, "uri": ROOT, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
        "terminalCondition": {"state": "CONDITION_SUCCEEDED", "type": "Ready"},
        "trafficStatuses": [{"revision": REVISION, "percent": 100}],
        "template": {"serviceAccount": runner.GATEWAY_SA,
                     "containers": [{"image": runner.IMAGE, "command": ["/nodejs/bin/node"],
                                     "args": ["functions/staging-marketplace/four-role/gateway.mjs"],
                                     "ports": [{"containerPort": 8080, "name": "http1"}],
                                     "env": [{"name": "OLDX_H2AH_ENABLED", "value": "false"}]}],
                     "vpcAccess": {"egress": "ALL_TRAFFIC", "networkInterfaces": [{
                         "network": "oldx-c2-staging-private-vpc",
                         "subnetwork": "oldx-c2-staging-asia-south1"}]}},
    }


class Journal:
    def __init__(self, timeline):
        self.timeline = timeline
        self.fail_on = None

    def record(self, event, **values):
        if event == self.fail_on:
            raise runner.Stop("JOURNAL_UNAVAILABLE")
        self.timeline.append((event, values))


class Scenario:
    def __init__(self, *, invoker=False):
        self.time = 0
        self.wall_offset = 0
        self.timeline = []
        self.journal = Journal(self.timeline)
        self.calls = []
        self.handlers = {}
        self.counts = {}
        self.exists = False
        self.initial_policy = {"version": 1, "etag": "original",
                               "bindings": [{"role": "roles/run.viewer",
                                             "members": ["user:synthetic@example.test"]}]}
        if invoker:
            self.initial_policy["bindings"].append({"role": runner.ROLE, "members": [runner.MEMBER]})
        self.policy = copy.deepcopy(self.initial_policy)
        self.attempt = runner.Attempt(self.request, self.journal, INVENTORY,
                                      clock=lambda: self.time,
                                      wall=lambda: 1800000000 + self.time + self.wall_offset,
                                      sleep=self.advance, owner_tag="synthetic")
        self.final_state = "SUCCEEDED"

    def advance(self, seconds):
        self.time += seconds

    def workflow(self):
        return {"name": runner.WF_NAME, "sourceContents": self.attempt.source,
                "labels": self.attempt.labels, "serviceAccount": runner.CALLER,
                "state": "ACTIVE", "revisionId": "000001-abc",
                "callLogLevel": "LOG_NONE", "executionHistoryLevel": "EXECUTION_HISTORY_BASIC",
                "createTime": "2026-12-03T00:00:00Z"}

    def terminal(self):
        value = {"name": EXEC_NAME, "state": self.final_state, "workflowRevisionId": "000001-abc"}
        if self.final_state == "SUCCEEDED":
            value["result"] = json.dumps(SUCCESS_BODY)
        elif self.final_state == "FAILED":
            value["error"] = {"payload": json.dumps({"tags": ["HttpError"], "code": 403}),
                              "context": "private-sentinel https://example.test"}
        return value

    def request(self, method, host, path, body, timeout):
        self.calls.append((method, host, path, body, self.time, timeout))
        self.timeline.append(("REQUEST", (method, path)))
        key = (method, path)
        count = self.counts.get(key, 0) + 1
        self.counts[key] = count
        self.time += 0.01
        handler = self.handlers.get((method, path, count)) or self.handlers.get(key)
        if handler is not None:
            return handler()
        if key == ("GET", runner.SERVICE_PATH):
            return 200, gateway()
        if key == ("GET", runner.POLICY_PATH):
            return 200, copy.deepcopy(self.policy)
        if key == ("GET", runner.WF_PATH):
            return (200, self.workflow()) if self.exists else (404, {})
        if key == ("POST", "/v1/iamPolicies:lintPolicy"):
            return 200, {}
        if key == ("POST", runner.CREATE_PATH):
            self.exists = True
            return 200, {"name": CREATE_OPERATION, "done": True, "response": {"name": runner.WF_NAME}}
        if key == ("POST", runner.SET_PATH):
            self.policy = {**copy.deepcopy(body["policy"]), "etag": "policy-" + str(count)}
            return 200, copy.deepcopy(self.policy)
        if key == ("POST", runner.EXEC_PATH):
            return 200, {"name": EXEC_NAME, "workflowRevisionId": "000001-abc"}
        if key == ("GET", "/v1/" + EXEC_NAME):
            return 200, self.terminal()
        if key == ("DELETE", runner.WF_PATH):
            self.exists = False
            return 200, {"name": DELETE_OPERATION, "done": True,
                         "response": {"@type": "type.googleapis.com/google.protobuf.Empty"}}
        raise AssertionError((method, path))

    def count(self, method, path):
        return self.counts.get((method, path), 0)

    def run(self):
        return self.attempt.run()


class RunnerTests(unittest.TestCase):
    def test_conditional_success_exact_source_condition_and_elapsed_wait(self):
        case = Scenario()
        self.assertEqual(case.run(), ("NONE", "NONE"))
        create = next(call for call in case.calls if call[2] == runner.CREATE_PATH)
        grant, restore = [call for call in case.calls if call[2] == runner.SET_PATH]
        submit = next(call for call in case.calls if call[2] == runner.EXEC_PATH)
        lint = next(call for call in case.calls if call[1] == runner.IAM_HOST)
        self.assertEqual(create[3]["serviceAccount"], runner.CALLER)
        yaml = create[3]["sourceContents"]
        self.assertEqual(yaml.count("call: http.get"), 1)
        self.assertIn(f'url: "{ROOT}/healthz"', yaml)
        self.assertIn(f'audience: "{ROOT}"', yaml)
        self.assertNotIn("retry:", yaml)
        condition = grant[3]["policy"]["bindings"][-1]["condition"]
        self.assertEqual(condition, lint[3]["condition"])
        self.assertIn("request.host == '" + ROOT.removeprefix("https://") + "'", condition["expression"])
        self.assertIn("request.path == '/healthz'", condition["expression"])
        self.assertIn("request.time < timestamp(", condition["expression"])
        self.assertLess(lint[4], create[4])
        self.assertGreaterEqual(submit[4] - grant[4], 480)
        self.assertTrue(submit[3]["disableConcurrencyQuotaOverflowBuffering"])
        self.assertEqual(grant[3]["policy"]["etag"], "original")
        self.assertEqual(restore[3]["policy"]["etag"], "policy-1")
        self.assertEqual(case.policy["bindings"], case.initial_policy["bindings"])
        self.assertEqual(case.attempt.target_reads, 11)
        self.assertEqual(case.count("POST", runner.EXEC_PATH), 1)
        self.assertEqual(case.attempt.health, "PASS")
        self.assertFalse(case.exists)

    def test_preexisting_invoker_is_preserved_without_wait_lint_or_iam_write(self):
        case = Scenario(invoker=True)
        self.assertEqual(case.run(), ("NONE", "NONE"))
        self.assertEqual(case.count("POST", runner.SET_PATH), 0)
        self.assertFalse(any(call[1] == runner.IAM_HOST for call in case.calls))
        self.assertLess(case.time, 1)
        self.assertEqual(case.policy, case.initial_policy)

    def test_private_failed_execution_saved_before_first_cleanup(self):
        case = Scenario()
        case.final_state = "FAILED"
        marks = case.run()
        self.assertEqual(marks, ("NONE", "NONE"))
        events = [event for event, _ in case.timeline]
        self.assertLess(events.index("EXECUTION_TERMINAL_EVIDENCE"), events.index("IAM_REMOVE_INTENT"))
        self.assertLess(events.index("EXECUTION_TERMINAL_EVIDENCE"), events.index("WORKFLOW_DELETE_INTENT"))
        evidence = dict(case.timeline)["EXECUTION_TERMINAL_EVIDENCE"]["execution"]
        self.assertIn("private-sentinel", evidence["error"]["context"])
        summary = "\n".join(case.attempt.summary(*marks))
        self.assertIn("POST_A3O_HTTP_STATUS=403", summary)
        self.assertNotIn("private-sentinel", summary)
        self.assertIn("POST_A3O_HEALTH=NOT_PASS", summary)

    def test_gateway_drift_and_public_policy_block_all_mutations(self):
        unsafe_gateway = gateway()
        unsafe_gateway["template"]["containers"][0]["env"][0]["value"] = "true"
        for path, payload in ((runner.SERVICE_PATH, unsafe_gateway),
                              (runner.POLICY_PATH, {"etag": "old", "bindings": [
                                  {"role": runner.ROLE, "members": ["allUsers"]}]})):
            with self.subTest(path=path):
                case = Scenario()
                case.handlers[("GET", path)] = lambda: (200, payload)
                self.assertNotEqual(case.run()[0], "NONE")
                self.assertTrue(all(call[0] == "GET" for call in case.calls))

    def test_missing_control_plane_traffic_and_override_stop(self):
        for field in ("trafficStatuses", "template"):
            with self.subTest(field=field):
                unsafe = gateway()
                unsafe.pop(field)
                with self.assertRaises(runner.Stop):
                    runner.gateway_snapshot(unsafe, INVENTORY)

    def test_revision_names_normalize_only_inside_exact_gateway(self):
        target = gateway()
        qualified = runner.SERVICE_NAME + "/revisions/" + REVISION
        target["latestReadyRevision"] = qualified
        target["trafficStatuses"][0]["revision"] = qualified
        target["uri"] = ROOT + "/"
        self.assertEqual(runner.gateway_snapshot(target, INVENTORY), target)
        target["trafficStatuses"][0]["revision"] = qualified.replace("oldx-staging", "other")
        with self.assertRaisesRegex(runner.Stop, "GATEWAY_TRAFFIC_NOT_PINNED"):
            runner.gateway_snapshot(target, INVENTORY)

    def test_lint_finding_or_unavailable_stops_before_mutation(self):
        for status, response in ((200, {"lintResults": [{"severity": "WARNING"}]}), (403, {})):
            with self.subTest(status=status):
                case = Scenario()
                case.handlers[("POST", "/v1/iamPolicies:lintPolicy")] = lambda: (status, response)
                self.assertNotEqual(case.run()[0], "NONE")
                self.assertEqual(case.count("POST", runner.CREATE_PATH), 0)
                self.assertEqual(case.count("POST", runner.SET_PATH), 0)

    def test_workflow_name_occupied_blocks_create(self):
        case = Scenario()
        case.exists = True
        self.assertEqual(case.run(), ("WORKFLOW_NAME_OCCUPIED", "NONE"))
        self.assertEqual(case.count("POST", runner.CREATE_PATH), 0)

    def test_ambiguous_create_not_replayed_or_deleted(self):
        case = Scenario()
        case.handlers[("POST", runner.CREATE_PATH)] = self.transport_timeout
        self.assertEqual(case.run(), ("API_TRANSPORT_OR_RESPONSE_UNCERTAIN",
                                      "WORKFLOW_OWNERSHIP_UNCERTAIN"))
        self.assertEqual(case.count("POST", runner.CREATE_PATH), 1)
        self.assertEqual(case.count("DELETE", runner.WF_PATH), 0)
        self.assertEqual(case.count("POST", runner.SET_PATH), 0)

    def test_pending_create_is_bounded_and_keeps_uncertain_workflow(self):
        case = Scenario()
        pending = lambda: (200, {"name": CREATE_OPERATION})
        case.handlers[("POST", runner.CREATE_PATH)] = pending
        case.handlers[("GET", "/v1/" + CREATE_OPERATION)] = pending
        self.assertEqual(case.run(), ("WORKFLOW_OPERATION_PENDING", "WORKFLOW_OWNERSHIP_UNCERTAIN"))
        self.assertEqual(case.count("GET", "/v1/" + CREATE_OPERATION), 12)
        self.assertEqual(case.count("DELETE", runner.WF_PATH), 0)

    def test_ambiguous_grant_has_no_unconditional_fallback_or_cleanup_write(self):
        case = Scenario()
        case.handlers[("POST", runner.SET_PATH)] = self.transport_timeout
        self.assertEqual(case.run(), ("API_TRANSPORT_OR_RESPONSE_UNCERTAIN",
                                      "IAM_GRANT_OWNERSHIP_UNCERTAIN"))
        self.assertEqual(case.count("POST", runner.SET_PATH), 1)
        self.assertEqual(case.count("POST", runner.EXEC_PATH), 0)
        self.assertTrue(case.exists)

    def test_policy_drift_before_execution_blocks_execution_and_restore(self):
        case = Scenario()
        case.handlers[("GET", runner.POLICY_PATH, 2)] = lambda: (
            200, {**case.policy, "etag": "different"})
        case.handlers[("GET", runner.POLICY_PATH, 3)] = lambda: (
            200, {**case.policy, "etag": "different"})
        self.assertEqual(case.run(), ("IAM_CHANGED_BEFORE_EXECUTION", "IAM_CHANGED_BEFORE_CLEANUP"))
        self.assertEqual(case.count("POST", runner.SET_PATH), 1)
        self.assertEqual(case.count("POST", runner.EXEC_PATH), 0)
        self.assertTrue(case.exists)

    def test_condition_near_expiry_stops_before_execution_but_allows_cleanup(self):
        case = Scenario()

        def elapsed():
            case.wall_offset = 500
            return 200, copy.deepcopy(case.policy)

        case.handlers[("GET", runner.POLICY_PATH, 2)] = elapsed
        self.assertEqual(case.run(), ("IAM_CONDITION_EXPIRY_INSUFFICIENT", "NONE"))
        self.assertEqual(case.count("POST", runner.EXEC_PATH), 0)
        self.assertEqual(case.count("POST", runner.SET_PATH), 2)
        self.assertFalse(case.exists)

    def test_stage_deadline_reserves_cleanup(self):
        case = Scenario()

        def inflate_time():
            case.time = 700
            return 200, copy.deepcopy(case.initial_policy)

        case.handlers[("GET", runner.POLICY_PATH)] = inflate_time
        self.assertEqual(case.run(), ("DEADLINE_OR_STAGE_BUDGET_EXHAUSTED", "NONE"))
        self.assertEqual(case.count("POST", runner.CREATE_PATH), 0)

    def test_execution_create_timeout_keeps_workflow_and_removes_owned_grant(self):
        case = Scenario()
        case.handlers[("POST", runner.EXEC_PATH)] = self.transport_timeout
        self.assertEqual(case.run(), ("API_TRANSPORT_OR_RESPONSE_UNCERTAIN",
                                      "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        self.assertEqual(case.count("POST", runner.EXEC_PATH), 1)
        self.assertEqual(case.policy["bindings"], case.initial_policy["bindings"])
        self.assertTrue(case.exists)

    def test_pending_execution_is_bounded_and_never_cancelled_or_deleted(self):
        case = Scenario()
        case.final_state = "QUEUED"
        self.assertEqual(case.run(), ("EXECUTION_PENDING", "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        polls = [call[4] for call in case.calls if call[2] == "/v1/" + EXEC_NAME]
        self.assertEqual(len(polls), 24)
        self.assertTrue(all(b - a >= 5 for a, b in zip(polls, polls[1:])))
        self.assertEqual(case.count("DELETE", runner.WF_PATH), 0)

    def test_mismatched_execution_revision_cannot_supply_evidence(self):
        case = Scenario()
        case.handlers[("GET", "/v1/" + EXEC_NAME)] = lambda: (
            200, {**case.terminal(), "workflowRevisionId": "other"})
        self.assertEqual(case.run(), ("EXECUTION_IDENTITY_OR_REVISION_CHANGED",
                                      "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        self.assertEqual(case.attempt.evidence, "NOT_CAPTURED")
        self.assertTrue(case.exists)

    def test_journal_failure_prevents_workflow_delete_after_execution(self):
        case = Scenario()
        case.journal.fail_on = "EXECUTION_TERMINAL_EVIDENCE"
        self.assertEqual(case.run(), ("JOURNAL_UNAVAILABLE", "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        self.assertEqual(case.attempt.evidence, "NOT_CAPTURED")
        self.assertEqual(case.policy["bindings"], case.initial_policy["bindings"])
        self.assertTrue(case.exists)

    def test_write_intent_failure_prevents_mutation(self):
        case = Scenario()
        case.journal.fail_on = "WORKFLOW_CREATE_INTENT"
        self.assertEqual(case.run(), ("JOURNAL_UNAVAILABLE", "NONE"))
        self.assertEqual(case.count("POST", runner.CREATE_PATH), 0)

    def test_revocation_failure_stops_cleanup_without_replay(self):
        case = Scenario()
        case.handlers[("POST", runner.SET_PATH, 2)] = self.transport_timeout
        self.assertEqual(case.run(), ("NONE", "API_TRANSPORT_OR_RESPONSE_UNCERTAIN"))
        self.assertEqual(case.count("POST", runner.SET_PATH), 2)
        self.assertEqual(case.attempt.evidence, "SAVED")
        self.assertTrue(case.exists)

    def test_replaced_workflow_never_deleted(self):
        case = Scenario(invoker=True)
        case.handlers[("GET", runner.WF_PATH, 4)] = lambda: (
            200, {**case.workflow(), "createTime": "changed"})
        self.assertEqual(case.run(), ("NONE", "WORKFLOW_CHANGED_BEFORE_CLEANUP"))
        self.assertEqual(case.count("DELETE", runner.WF_PATH), 0)

    def test_ambiguous_delete_is_not_replayed(self):
        case = Scenario(invoker=True)
        case.handlers[("DELETE", runner.WF_PATH)] = self.transport_timeout
        self.assertEqual(case.run(), ("NONE", "API_TRANSPORT_OR_RESPONSE_UNCERTAIN"))
        self.assertEqual(case.count("DELETE", runner.WF_PATH), 1)
        self.assertFalse(case.attempt.workflow_deleted)

    def test_terminal_without_error_is_not_sufficient_for_delete(self):
        case = Scenario()
        case.final_state = "FAILED"
        case.handlers[("GET", "/v1/" + EXEC_NAME)] = lambda: (
            200, {key: val for key, val in case.terminal().items() if key != "error"})
        self.assertEqual(case.run(), ("NONE", "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        self.assertEqual(case.attempt.evidence, "INCOMPLETE")

    def test_marker_and_journal_are_exclusive_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "marker"
            journal = Path(directory) / "journal"
            runner.claim_marker(marker)
            with self.assertRaises(FileExistsError):
                runner.claim_marker(marker)
            store = runner.Journal(journal)
            try:
                store.record("SYNTHETIC", value="test")
            finally:
                store.close()
            with self.assertRaises(FileExistsError):
                runner.Journal(journal)
            for path in (marker, journal):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(journal.read_text()), {"event": "SYNTHETIC", "value": "test"})

    def test_cli_requires_approval_and_exclusivity_before_touching_inventory(self):
        with (patch.object(os, "geteuid", return_value=0),
              patch.object(runner.sys, "argv", ["runner", runner.APPROVAL]),
              patch.object(runner, "read_inventory") as read,
              contextlib.redirect_stdout(io.StringIO()) as output):
            self.assertEqual(runner.main(), 1)
        read.assert_not_called()
        self.assertIn("ROOT_APPROVAL_AND_EXCLUSIVE_WINDOW_REQUIRED", output.getvalue())

    def test_transport_does_not_follow_redirect_or_read_its_body(self):
        with patch.object(runner.http.client, "HTTPSConnection") as connect:
            api = runner.Transport("synthetic-token")
            conn = connect.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            response.status = 307
            self.assertEqual(api("POST", runner.WF_HOST, runner.CREATE_PATH, {}, 2), (307, {}))
            conn.request.assert_called_once()
            response.read.assert_not_called()
            conn.close.assert_called_once()
            self.assertFalse(api.context.keylog_filename)

    def test_transport_oversized_payload_stops_before_parsing(self):
        with patch.object(runner.http.client, "HTTPSConnection") as connect:
            api = runner.Transport("synthetic-token")
            conn = connect.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b"x" * (runner.MAX_RESPONSE + 1)
            with self.assertRaisesRegex(runner.Stop, "API_RESPONSE_TOO_LARGE"):
                api("GET", runner.EXEC_HOST, "/v1/" + EXEC_NAME, None, 2)
            conn.request.assert_called_once()
            response.read.assert_called_once_with(runner.MAX_RESPONSE + 1)

    def test_transport_requires_trusted_clock_only_for_exact_condition_lint(self):
        now = 1800000000
        for date, expiry, stop in (
            (None, now + 1140, "IAM_LINT_SERVER_CLOCK_UNAVAILABLE"),
            (formatdate(now - 90, usegmt=True), now + 1140, "IAM_LINT_SERVER_CLOCK_UNAVAILABLE"),
            (formatdate(now, usegmt=True), now + 1201, "IAM_CONDITION_EXPIRY_INVALID"),
            (formatdate(now, usegmt=True), now + 1140, None),
        ):
            with (self.subTest(date=date, expiry=expiry), patch.object(runner.time, "time", return_value=now),
                  patch.object(runner.http.client, "HTTPSConnection") as connect):
                api = runner.Transport("synthetic-token")
                response = connect.return_value.getresponse.return_value.__enter__.return_value
                response.status = 200
                response.getheader.return_value = date
                response.read.return_value = b"{}"
                body = {"condition": runner.temporary_condition(ROOT, expiry, "synthetic")}
                if stop:
                    with self.assertRaisesRegex(runner.Stop, stop):
                        api("POST", runner.IAM_HOST, "/v1/iamPolicies:lintPolicy", body, 2)
                    response.read.assert_not_called()
                else:
                    self.assertEqual(api("POST", runner.IAM_HOST, "/v1/iamPolicies:lintPolicy", body, 2),
                                     (200, {}))

    def test_inventory_scope_and_mode_using_synthetic_file(self):
        inventory = {
            "schema": "bajuto.step05.a3i.terminal-condition-remainder-readonly.v1",
            "project": runner.PROJECT, "region": runner.REGION, "gatewayName": runner.SERVICE_NAME,
            "workflowName": runner.OLD_WF_NAME, "caller": runner.CALLER,
            "status": "READONLY_PREFLIGHT_PASS_NO_IAM_OR_WORKFLOW_WRITES",
            "workflowNameCheck": "404_NOT_FOUND_OR_NOT_VISIBLE",
            "cloudGETs": 3, "cloudWrites": 0, "productEnabled": False, "productionEnabled": False,
            "gatewayUid": INVENTORY[0], "gatewayGeneration": INVENTORY[1],
            "gatewayLatestReadyRevision": REVISION, "gatewayUri": ROOT,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic-inventory"
            path.write_text(json.dumps(inventory))
            path.chmod(0o600)
            real_fstat = os.fstat

            def root_fstat(fd):
                data = real_fstat(fd)
                return SimpleNamespace(st_mode=data.st_mode, st_size=data.st_size, st_uid=0,
                                       st_mtime_ns=data.st_mtime_ns, st_ctime_ns=data.st_ctime_ns)

            with patch.object(runner.os, "fstat", side_effect=root_fstat):
                self.assertEqual(runner.read_inventory(path), INVENTORY)
                path.chmod(0o644)
                with self.assertRaisesRegex(runner.Stop, "INVENTORY_FILE_INVALID"):
                    runner.read_inventory(path)
                path.chmod(0o600)
                path.write_text(json.dumps({**inventory, "cloudWrites": 1}))
                with self.assertRaisesRegex(runner.Stop, "INVENTORY_SCOPE_INVALID"):
                    runner.read_inventory(path)

    def test_cleanup_readback_failure_retains_workflow(self):
        case = Scenario()
        case.handlers[("GET", runner.POLICY_PATH, 4)] = self.transport_timeout
        self.assertEqual(case.run(), ("NONE", "API_TRANSPORT_OR_RESPONSE_UNCERTAIN"))
        self.assertFalse(case.attempt.grant_removed)
        self.assertTrue(case.exists)

    def test_durably_records_terminal_create_ack_if_followup_transport_fails(self):
        case = Scenario(invoker=True)
        case.handlers[("POST", runner.EXEC_PATH)] = lambda: (200, case.terminal())
        case.handlers[("GET", "/v1/" + EXEC_NAME)] = self.transport_timeout
        self.assertEqual(case.run(), ("API_TRANSPORT_OR_RESPONSE_UNCERTAIN",
                                      "EXECUTION_OR_EVIDENCE_UNCERTAIN"))
        ack = dict(case.timeline)["EXECUTION_CREATE_ACK"]["execution"]
        self.assertEqual(ack["state"], "SUCCEEDED")
        self.assertEqual(ack["name"], EXEC_NAME)
        self.assertTrue(case.exists)

    @staticmethod
    def transport_timeout():
        raise runner.Stop("API_TRANSPORT_OR_RESPONSE_UNCERTAIN")


if __name__ == "__main__":
    unittest.main()
