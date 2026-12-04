"""Focused offline tests for the owner-root recovery launcher."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().with_name("step05-a3v-frontend-recovery-owner-root.py")
bridge = SimpleNamespace(**runpy.run_path(str(PATH)))


def runner():
    ns = {"__name__": "recovery_fixture", "__file__": str(bridge.RUNNER)}
    exec(compile(bridge.recovery_source(), str(bridge.RUNNER), "exec"), ns)
    return ns


class RecoveryLauncherTests(unittest.TestCase):
    def test_windows_bootstrap_and_approved_recipe_pins(self):
        line, = [line for line in PATH.with_suffix(".cmd").read_text().splitlines()
                 if "wsl.exe" in line]
        self.assertIn("-d OLDX-Ubuntu-24.04 -u root", line)
        code = line.split(' -c "', 1)[1][:-1]
        compile(code, "<windows-bootstrap>", "exec")
        self.assertIn(hashlib.sha256(PATH.read_bytes()).hexdigest(), code)
        ns = runner()
        recipe = ns["decode"](ns["pinned"](ns["RECIPE"], ns["RECIPE_SHA"]))
        self.assertEqual(recipe["images"], [ns["IMAGE"] + ":" + ns["TAG"]])
        self.assertIn("frontend-recovery-once", ns["TAG"])
        self.assertEqual(ns["APPROVAL"], bridge.APPROVAL)
        self.assertEqual(ns["STATE"], bridge.STATE)
        self.assertEqual(ns["load_policy"]()["RECIPE_SHA"], ns["RECIPE_SHA"])
        ns["pinned"](ns["KEY"], ns["KEY_SHA"])
        ns["pinned"](ns["REPORTER"], ns["REPORTER_SHA"])

    def test_only_three_project_and_agent_permissions_use_cli(self):
        ns = runner()
        calls = []

        def capture(argv, _env, _timeout):
            calls.append(argv)
            return b"CAN_ACCESS\n"

        ns["capture"] = capture
        ns["cli_permissions"] = lambda checks: bridge.permissions(ns, checks)
        rest = []

        def request(method, host, path, body=None, **_kwargs):
            rest.append((method, host, path))
            if path.endswith(":testIamPermissions"):
                return 200, {"permissions": list(body["permissions"])}
            if "/commits/" in path:
                return 200, {"sha": "b1168587a1e939f60b17de9ba5624e369b539676"}
            if host == "api.github.com":
                return 200, {"private": False}
            if host == "serviceusage.googleapis.com":
                return 200, {"state": "ENABLED"}
            if host == "policytroubleshooter.googleapis.com":
                return 200, {"overallAccessState": "CAN_ACCESS"}
            return 404, {}

        ns["preflight"](SimpleNamespace(json=request), ns["decode"](ns["RECIPE"].read_bytes()))
        self.assertEqual(sum(host == "policytroubleshooter.googleapis.com" for _, host, _ in rest), 4)
        self.assertEqual([next(arg for arg in argv if arg.startswith("--permission=")) for argv in calls], [
            "--permission=logging.logEntries.create", "--permission=iam.serviceAccounts.getAccessToken",
            "--permission=containeranalysis.occurrences.create",
        ])
        self.assertTrue(all("--billing-project=oldx-staging" in argv for argv in calls))
        self.assertIn("//cloudresourcemanager.googleapis.com/projects/oldx-staging", calls[0])
        self.assertEqual(rest[-1], ("GET", "artifactregistry.googleapis.com", ns["TAG_PATH"]))

    def test_scanner_native_metadata_and_digest_mismatch(self):
        ns = runner()
        now = datetime.now(timezone.utc)
        raw_db = {"built": now.isoformat(), "schemaVersion": "6"}
        child = "sha256:" + "a" * 64
        reference = ns["IMAGE"] + "@" + child
        config = "sha256:" + "b" * 64
        metadata = {"userInput": "docker:" + reference, "imageID": config, "manifestDigest": child}
        sbom = {"artifacts": [{}], "source": {"metadata": metadata}, "descriptor": {"version": "1.57.1"}}
        scan = {"matches": [], "descriptor": {"version": "0.122.1", "db": {"status": raw_db}}}
        summary = lambda: ns["scan_summary"](json.dumps(sbom).encode(), json.dumps(scan).encode(),
                                             reference, config, (now, "6"))
        self.assertEqual(summary()["packages"], 1)
        metadata["manifestDigest"] = config
        with self.assertRaisesRegex(ns["Stop"], "SCAN_IDENTITY_OR_METADATA_UNVERIFIED"):
            summary()

    def test_failure_has_one_post_and_private_terminal_receipt(self):
        ns = runner()
        job = "12345678-1234-4123-8123-123456789abc"
        build = {"id": job, "status": "FAILURE", "failureInfo": {"detail": "private synthetic detail"}}
        calls, receipts = [], []

        def request(method, host, path, body=None, **_kwargs):
            calls.append((method, host, path, body))
            if method == "POST":
                return 200, {"name": "projects/oldx-staging/locations/asia-south1/operations/example",
                             "metadata": {"build": {"id": job}}}
            return 200, build

        recipe = ns["RECIPE"].read_bytes()
        with self.assertRaisesRegex(ns["Stop"], "BUILD_TERMINAL_NOT_SUCCESS"):
            ns["submit_once"](SimpleNamespace(json=request), recipe, ns["decode"](recipe),
                              lambda phase, **data: receipts.append((phase, data)))
        self.assertEqual([entry[0] for entry in calls], ["POST", "GET"])
        self.assertEqual(calls[0][3], recipe)
        self.assertEqual(receipts[-1], ("BUILD_TERMINAL", {"status": "FAILURE", "build": build}))

    def test_report_drops_root_before_sending_sanitized_payload(self):
        ns = runner()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1001, pw_dir="/home/bajuto-dev")), \
                 patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as execute:
                self.assertTrue(bridge.report(ns, work, "fixture-event", "HOLD", 1))
            args, kwargs = execute.call_args
            self.assertEqual(args[0][:4], ["/usr/sbin/runuser", "--user", "bajuto-dev", "--"])
            self.assertEqual(json.loads(kwargs["input"]), {
                "schema": "oldx.task36.report.v1", "event_id": "fixture-event",
                "stage": "A3V_STAGE1", "origin": "ACTUAL_LOCAL", "status": "HOLD", "exit_code": 1,
            })
            self.assertEqual((work / "sanitized-report.json").read_bytes(), kwargs["input"])


if __name__ == "__main__":
    unittest.main()
