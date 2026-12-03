import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).with_name("step05-a3v-managed-stage1-once.py")
spec = importlib.util.spec_from_file_location("launcher", path)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
recipe_bytes = launcher.pinned(launcher.RECIPE, launcher.RECIPE_SHA)
recipe = launcher.decode(recipe_bytes)
job = "01234567-0123-4567-8901-012345678901"
child = "sha256:" + "1" * 64


class Prerequisites:
    def __init__(self, state="CAN_ACCESS", tag=404):
        self.calls = []
        self.state, self.tag = state, tag

    def json(self, method, host, path, body=None, **kwargs):
        self.calls.append((method, host, path, body, kwargs))
        if host == "api.github.com":
            return 200, {"private": False, "sha": recipe["source"]["gitSource"]["revision"]}
        if host == "serviceusage.googleapis.com":
            return 200, {"state": "ENABLED"}
        if host == "policytroubleshooter.googleapis.com":
            return 200, {"overallAccessState": self.state}
        if path.endswith(":testIamPermissions"):
            return 200, {"permissions": list(body["permissions"])}
        if path == launcher.TAG_PATH:
            return self.tag, {}
        raise AssertionError(path)


class BuildAPI:
    def __init__(self, journal, statuses, ambiguous=False):
        self.journal, self.statuses, self.ambiguous = journal, iter(statuses), ambiguous
        self.calls = []

    def json(self, method, host, path, body=None, **kwargs):
        self.calls.append((method, path))
        assert host == "cloudbuild.googleapis.com"
        if method == "POST":
            assert self.journal[0][0] == "SUBMIT_INTENT" and body == recipe_bytes
            assert path == launcher.SUBMIT_PATH
            if self.ambiguous:
                raise launcher.Stop("API_TRANSPORT_UNCERTAIN")
            return 200, {"name": launcher.LOCATION + "/operations/one-op", "metadata": {"build": {"id": job}}}
        assert path == launcher.BUILD_PATH + "/" + job
        return 200, {
            "id": job, "status": next(self.statuses), "projectId": launcher.PROJECT,
            "serviceAccount": recipe["serviceAccount"], "images": recipe["images"],
            "sourceProvenance": {"resolvedGitSource": recipe["source"]["gitSource"]},
            "steps": [{**step, "status": "SUCCESS"} for step in recipe["steps"]],
            "results": {"images": [{"name": recipe["images"][0], "digest": child}]},
        }


class LauncherTests(unittest.TestCase):
    def test_approved_inputs_load_and_mutation_fails(self):
        launcher.load_policy()
        launcher.pinned(launcher.REPORTER, launcher.REPORTER_SHA)
        launcher.pinned(launcher.KEY, launcher.KEY_SHA)
        with tempfile.TemporaryDirectory() as work:
            changed = Path(work) / "request"
            changed.write_bytes(recipe_bytes + b" ")
            with self.assertRaisesRegex(launcher.Stop, "PINNED_INPUT"):
                launcher.pinned(changed, launcher.RECIPE_SHA)

    def test_preflight_only_exact_reads_and_no_public_bearer(self):
        api = Prerequisites()
        launcher.preflight(api, recipe)
        self.assertEqual(len(api.calls), 17)
        self.assertTrue(all(call[4].get("auth") is False for call in api.calls[:2]))
        self.assertEqual(api.calls[-1][2], launcher.TAG_PATH)
        self.assertTrue(all(call[0] == "GET" or call[2].endswith(":testIamPermissions")
                            or call[2].startswith("/v3/iam:troubleshoot?") for call in api.calls))

    def test_unknown_access_or_occupied_tag_stops(self):
        for api, reason in ((Prerequisites(state="UNKNOWN_INFO_DENIED"), "ACCESS"),
                            (Prerequisites(tag=200), "TAG_OCCUPIED")):
            with self.subTest(reason=reason), self.assertRaisesRegex(launcher.Stop, reason):
                launcher.preflight(api, recipe)

    def run_submission(self, api, journal, clock=lambda: 0):
        return launcher.submit_once(api, recipe_bytes, recipe,
                                    lambda phase, **data: journal.append((phase, data)),
                                    clock=clock, sleep=lambda _: None)

    def test_single_post_exact_job_and_worker_success(self):
        journal = []
        api = BuildAPI(journal, ["QUEUED", "SUCCESS"])
        self.assertEqual(self.run_submission(api, journal), (job, child))
        self.assertEqual([method for method, _ in api.calls], ["POST", "GET", "GET"])
        self.assertEqual(journal[-1][0], "BUILD_SMOKE_AND_PUBLICATION_REPORTED")

    def test_ambiguous_post_is_never_replayed(self):
        journal = []
        api = BuildAPI(journal, [], ambiguous=True)
        with self.assertRaisesRegex(launcher.Stop, "TRANSPORT_UNCERTAIN"):
            self.run_submission(api, journal)
        self.assertEqual(len(api.calls), 1)
        self.assertEqual(len(journal), 1)

    def test_documented_operation_name_and_wrong_project(self):
        operation = {"name": "operations/build/oldx-staging/example",
                     "metadata": {"build": {"id": job, "projectId": launcher.PROJECT}}}
        self.assertEqual(launcher.build_id(operation), job)
        operation["name"] = "operations/build/another-project/example"
        with self.assertRaisesRegex(launcher.Stop, "SUBMIT_ACK_UNCERTAIN"):
            launcher.build_id(operation)

    def test_pending_build_hits_deadline_without_cancellation(self):
        journal = []
        api = BuildAPI(journal, ["WORKING"])
        clock = iter([0, 1, 1795])
        with self.assertRaisesRegex(launcher.Stop, "POLL_DEADLINE"):
            self.run_submission(api, journal, lambda: next(clock))
        self.assertEqual([method for method, _ in api.calls], ["POST", "GET"])

    def test_success_with_failed_smoke_or_foreign_source_is_rejected(self):
        api = BuildAPI([], ["SUCCESS"])
        _, build = api.json("GET", "cloudbuild.googleapis.com", launcher.BUILD_PATH + "/" + job)
        build["steps"][1]["status"] = "FAILURE"
        with self.assertRaisesRegex(launcher.Stop, "WORKER_SMOKE"):
            launcher.successful_child(build, job, recipe)
        build["sourceProvenance"] = {}
        with self.assertRaisesRegex(launcher.Stop, "BUILD_SCOPE"):
            launcher.successful_child(build, job, recipe)

    def test_manifest_index_stops_before_config_read(self):
        manifest = b'{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}'
        index = "sha256:" + launcher.digest(manifest)

        class Registry:
            def json(self, method, host, path, body, **kwargs):
                return 200, {"name": launcher.TAG_PATH[4:], "version": launcher.PACKAGE + "/versions/" + index}

            def raw(self, method, host, path, **kwargs):
                assert path == launcher.DOCKER_PATH + "/manifests/" + index
                return 200, manifest

        with self.assertRaisesRegex(launcher.Stop, "DIRECT_CHILD_REQUIRED"):
            launcher.exact_artifact(Registry(), index)

    def test_private_receipt_is_exclusive(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "journal"
            launcher.save(target, b"original")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                launcher.save(target, b"second")
            self.assertEqual(target.read_bytes(), b"original")

    def test_scan_binds_source_digest_and_preflight_db(self):
        now = launcher.datetime.now(launcher.timezone.utc)
        db = {"built": now.isoformat(timespec="seconds"), "schemaVersion": "v6.1.3"}
        expected = launcher.db_metadata(db, now)
        ref = launcher.IMAGE + "@" + child
        sbom = {"source": {"target": {"userInput": ref, "imageID": child}},
                "artifacts": [{}], "descriptor": {"version": "1.2.3"}}
        scan = {"descriptor": {"version": "1.2.3", "db": {"status": db}},
                "matches": [{"vulnerability": {"severity": "High"}}]}
        encode = lambda obj: json.dumps(obj).encode()
        self.assertEqual(launcher.scan_summary(encode(sbom), encode(scan), ref, child, expected)["severity"],
                         {"High": 1})
        with self.assertRaisesRegex(launcher.Stop, "SCAN_DB_CHANGED"):
            launcher.scan_summary(encode(sbom), encode(scan), ref, child, (now, "6.0.0"))
        with self.assertRaisesRegex(launcher.Stop, "SCAN_IDENTITY"):
            launcher.scan_summary(encode(sbom), encode(scan), ref, launcher.OLD_CHILD, expected)

    def test_reporting_passes_only_structured_receipt_on_stdin(self):
        with tempfile.TemporaryDirectory() as work, patch.object(launcher.subprocess, "run") as run:
            run.return_value.returncode = 0
            self.assertTrue(launcher.report(Path(work), job, "HOLD", 1))
            argv = run.call_args.args[0]
            self.assertEqual(argv[-2:], [str(launcher.REPORTER), "publish"])
            payload = json.loads(run.call_args.kwargs["input"])
            self.assertEqual(set(payload), {"schema", "event_id", "stage", "origin", "status", "exit_code"})
            self.assertFalse(run.call_args.kwargs["shell"])


if __name__ == "__main__":
    unittest.main()
