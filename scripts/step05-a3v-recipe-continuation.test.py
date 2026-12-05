"""Focused offline regressions for the retained recipe serialization recovery."""

import base64
from copy import deepcopy
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

NEW = runpy.run_path(str(Path(__file__).with_name("step05-a3v-recipe-continuation.py")))["continue_verification"].__globals__
POST, SIGNED = NEW["POST"], NEW["SIGNED"]
POLICY = POST["load_policy"]()
RECIPE = POLICY["decode"](POST["RECIPE"].read_bytes())
SOURCE = RECIPE["source"]["gitSource"]
SHA = NEW["CHILD"].removeprefix("sha256:")


def encoded(config):
    return base64.b64encode(json.dumps(config).encode()).decode()


def fixture():
    config = deepcopy(RECIPE)
    config["sourceProvenance"] = {"resolvedGitSource": deepcopy(SOURCE)}
    config["options"].update(pool={"name": ""}, workerRelease="legacy")
    for step in config["steps"]:
        step.update(status="SUCCESS",
                    timing={"startTime": "2026-12-04T16:00:00.100000001Z",
                            "endTime": "2026-12-04T16:10:00Z"},
                    pullTiming={"startTime": "2026-12-04T15:59:00Z", "endTime": "2026-12-04T16:00:00Z"})
    terminal = deepcopy(config)
    terminal["createTime"] = "2026-12-04T15:58:00Z"
    terminal["options"].pop("pool")
    terminal["options"].pop("workerRelease")
    terminal["options"]["resolvedWorkerRelease"] = "legacy"
    terminal["steps"][0]["timing"]["endTime"] = "2026-12-04T16:10:00.000Z"
    workers = []
    for step in RECIPE["steps"]:
        image = step["name"]
        sha = image.rsplit("@sha256:", 1)[1]
        workers.append({"uri": image + "@sha256:" + sha, "digest": {"sha256": sha}})
    statement = {
        "_type": "https://in-toto.io/Statement/v1", "predicateType": POLICY["PREDICATE"],
        "subject": [{"name": SIGNED["HTTPS_SUBJECT"], "digest": {"sha256": SHA}}],
        "predicate": {
            "buildDefinition": {"buildType": POLICY["BUILD_TYPE"],
                                "externalParameters": {"sourceToBuild": None},
                                "resolvedDependencies": [{"uri": "git+" + SOURCE["url"],
                                                          "digest": {"gitCommit": SOURCE["revision"]}}, *workers]},
            "runDetails": {"builder": {"id": POLICY["BUILDER"]}, "metadata": {
                "invocationId": "https://cloudbuild.googleapis.com/v1/projects/oldx-staging/"
                                "locations/asia-south1/builds/" + NEW["JOB"]}},
        },
    }
    return statement, config, terminal


def check(statement, config, terminal):
    defn = statement["predicate"]["buildDefinition"]
    defn["externalParameters"]["buildConfig"] = encoded(config)
    return SIGNED["signed_checks"](
        statement, RECIPE, POLICY,
        serialization=lambda definition, external: NEW["serialization_checks"](
            definition, external, RECIPE, POLICY, terminal),
    )


class RecipeRecoveryTests(unittest.TestCase):
    def test_observed_serialization_is_bound_to_approved_recipe_and_terminal(self):
        statement, config, terminal = fixture()
        self.assertTrue(all(check(statement, config, terminal).values()))
        definition = statement["predicate"]["buildDefinition"]
        definition["resolvedDependencies"][0]["digest"] = {"sha1": SOURCE["revision"]}
        config["options"]["pool"] = None
        config["options"]["workerRelease"] = ""
        self.assertTrue(all(check(statement, config, terminal).values()))

    def test_combined_security_drift_is_reported_in_one_pass(self):
        statement, config, terminal = fixture()
        config["steps"][0]["script"] += " changed"
        config["steps"][1]["timing"]["startTime"] = "2026-12-04T16:00:00.100000002Z"
        config["options"].update(pool={"name": "projects/other/locations/asia-south1/workerPools/private"},
                                 workerRelease="regular", logging="LEGACY")
        config["sourceProvenance"]["resolvedRepoSource"] = {"commitSha": "0" * 40}
        dependencies = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
        dependencies[0]["digest"]["sha1"] = SOURCE["revision"]
        dependencies[1]["uri"] += "?different"
        self.assertEqual({name for name, valid in check(statement, config, terminal).items() if not valid},
                         {"STEPS", "TIMES", "OPTIONS", "POOL", "RELEASE", "RESOLVED", "GIT", "IMAGES"})

    def test_terminal_pool_and_release_are_independent_guards(self):
        statement, config, terminal = fixture()
        terminal["options"]["workerPool"] = "projects/other/locations/asia-south1/workerPools/private"
        terminal["options"]["resolvedWorkerRelease"] = "2026.09"
        checks = check(statement, config, terminal)
        self.assertFalse(checks["POOL"])
        self.assertFalse(checks["RELEASE"])
        terminal["options"].pop("workerPool")
        terminal["options"]["resolvedWorkerRelease"] = "legacy"
        config["options"]["pool"] = {"name": "", "unexpected": ""}
        self.assertFalse(check(statement, config, terminal)["POOL"])
        terminal["createTime"] = "2027-03-28T00:00:00Z"
        self.assertFalse(check(statement, config, terminal)["RELEASE"])

    def test_prior_event_binds_both_saved_hashes_and_blocks_partial_scan(self):
        manifest, bundle = b"manifest", b"original DSSE"
        with tempfile.TemporaryDirectory() as temp, patch.dict(POST, protected=lambda path: True):
            path = Path(temp)

            def put(name, value):
                file = path / name
                file.write_text(json.dumps(value))
                file.chmod(0o600)

            put("sanitized-report.json", {"schema": "oldx.task36.report.v1", "event_id": NEW["EVENT"],
                                         "stage": "A3V_POST_BUILD", "origin": "ACTUAL_LOCAL", "status": "HOLD",
                                         "exit_code": 1, "phase": "SIGNED_PROVENANCE",
                                         "reason": "SIGNED_CHECKS_FAILED_RECIPE_SOURCE"})
            put("phase-SIGNED_PROVENANCE.json", {"phase": "SIGNED_PROVENANCE", "digest": NEW["CHILD"],
                                                 "event": NEW["EVENT"]})
            put("retained-signed-checks.json", {
                "checks": {"SCHEMA": True, "SUBJECT": True, "BUILDER": True, "JOB": True, "MODE": True,
                           "RECIPE": False, "SOURCE": False},
                "digest": NEW["CHILD"], "job": NEW["JOB"], "manifestSha256": POST["digest"](manifest),
                "envelopeSha256": POST["digest"](bundle),
            })
            NEW["check_previous"](path, POLICY["bounded_read"], manifest, bundle)
            with self.assertRaisesRegex(POST["Stop"], "SIGNED_HOLD_FILE_HASH_OR_CHECKS_UNVERIFIED"):
                NEW["check_previous"](path, POLICY["bounded_read"], manifest, bundle + b" ")
            put("gateway.grype.json", {})
            with self.assertRaisesRegex(POST["Stop"], "SIGNED_HOLD_CUSTODY_OR_SCAN_STARTED"):
                NEW["check_previous"](path, POLICY["bounded_read"], manifest, bundle)

    def test_only_authenticated_full_success_reaches_custody_without_refetch(self):
        statement, config, terminal = fixture()
        check(statement, config, terminal)
        authentication = Mock(side_effect=POLICY["Stop"]("DSSE_SIGNATURE_UNVERIFIED"))
        tools = Mock(return_value=([], {}, {}, b"synthetic"))
        custody = Mock(return_value={"scan": "done"})
        no_fetch = Mock(side_effect=AssertionError("unexpected registry or evidence refetch"))
        with patch.dict(POST, load_policy=lambda: {**POLICY, "authenticated_statement": authentication},
                        verify_journal=Mock(return_value=terminal), owner_tools=tools,
                        verify_custody_and_scan=custody, registry_manifest=no_fetch, evidence_call=no_fetch,
                        evidence=Mock()), \
                patch.dict(SIGNED, retained_evidence=Mock(return_value=(b"retained manifest", {}, b"{}"))), \
                patch.dict(NEW, check_previous=Mock()), patch.object(NEW["os"], "chdir"), \
                patch.dict(NEW["os"].environ):
            run = NEW["continue_verification"]
            with self.assertRaisesRegex(POLICY["Stop"], "DSSE_SIGNATURE_UNVERIFIED"):
                run(Path("/synthetic"), Mock())
            authentication.side_effect = None
            authentication.return_value = deepcopy(statement)
            authentication.return_value["predicate"]["buildDefinition"]["resolvedDependencies"][0]["uri"] += "#x"
            with self.assertRaisesRegex(POST["Stop"], "SIGNED_CHECKS_FAILED_GIT"):
                run(Path("/synthetic"), Mock())
            tools.assert_not_called()
            custody.assert_not_called()
            authentication.return_value = statement
            self.assertEqual(run(Path("/synthetic"), Mock()), {"scan": "done"})
            custody.assert_called_once()
            no_fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
