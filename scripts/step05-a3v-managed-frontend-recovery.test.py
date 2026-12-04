"""Offline tests for the A3V frontend-only managed recipe delta."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
RECOVERY = "step05-a3v-managed-frontend-recovery-provenance.py"
ORIGINAL = "step05-a3v-managed-provenance.py"
SPEC = importlib.util.spec_from_file_location("recovery_policy", SCRIPTS / RECOVERY)
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)
OLD_REQUEST = "a3v-managed-gateway-build.request.json"
NEW_REQUEST = "a3v-managed-gateway-frontend-recovery.request.json"
OLD_BYTES = (policy.ASSETS / OLD_REQUEST).read_bytes()
NEW_BYTES = (policy.ASSETS / NEW_REQUEST).read_bytes()
OLD = policy.decode(OLD_BYTES)
NEW = policy.decode(NEW_BYTES)
FRONTEND = ("docker.io/docker/dockerfile:1.4.3@sha256:"
            "ad87fb03593d1b71f9a1cfc1406c4aafcb253b1dabebf569768d6e6166836f34")
FRONTEND_ARG = "--build-arg BUILDKIT_SYNTAX=" + FRONTEND + " "


class FrontendRecoveryTests(unittest.TestCase):
    def test_only_frontend_and_candidate_identifiers_change(self):
        expected = copy.deepcopy(OLD)
        old_image, = OLD["images"]
        new_image = old_image.rsplit(":", 1)[0] + ":a3v-b116858-frontend-recovery-once"
        expected["images"] = [new_image]
        expected["tags"] = ["oldx-a3v-managed-gateway-frontend-recovery-once"]
        build = expected["steps"][1]["script"].replace(old_image, new_image)
        expected["steps"][1]["script"] = build.replace(
            "--pull --network=none ", "--pull --network=none " + FRONTEND_ARG, 1)
        self.assertEqual(NEW, expected)
        self.assertEqual(expected["steps"][0], OLD["steps"][0])

    def test_policy_delta_keeps_all_verification_rules(self):
        self.assertEqual(policy.digest(NEW_BYTES), policy.RECIPE_SHA)
        self.assertNotEqual(policy.digest(OLD_BYTES), policy.RECIPE_SHA)
        expected = (SCRIPTS / ORIGINAL).read_text().replace(OLD_REQUEST, NEW_REQUEST)
        expected = expected.replace(policy.digest(OLD_BYTES), policy.RECIPE_SHA)
        self.assertEqual((SCRIPTS / RECOVERY).read_text(), expected)

    def test_exact_gateway_dockerfile_keeps_the_isolated_exec_guard(self):
        path = "deployment/four-role/Dockerfile.gateway"
        revision = NEW["source"]["gitSource"]["revision"]
        original = subprocess.check_output(["git", "show", f"{revision}:{path}"],
                                           cwd=SCRIPTS.parent)
        self.assertEqual((SCRIPTS.parent / path).read_bytes(), original)
        self.assertEqual(original.splitlines()[96:98], [
            b"USER 65532:65532",
            b'RUN --network=none ["/nodejs/bin/node", "scripts/step05-four-role-image-import-check.mjs", "gateway"]',
        ])

    def test_mock_docker_receives_pin_and_build_failure_stops_before_smoke(self):
        script = NEW["steps"][1]["script"]
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / "docker"
            docker.write_text('#!/bin/bash\nprintf "%s\\n" "$DOCKER_BUILDKIT" "$@"\nexit 73\n')
            docker.chmod(0o700)
            result = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True,
                                    env={**os.environ, "PATH": tmp})
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "1", "build", "--platform=linux/amd64", "--pull", "--network=none",
            "--build-arg", "BUILDKIT_SYNTAX=" + FRONTEND,
            "--file", "/a3v-proof/gateway/deployment/four-role/Dockerfile.gateway",
            "--tag", NEW["images"][0], "/a3v-proof/gateway",
        ])

    def test_signed_config_policy_rejects_missing_or_changed_frontend(self):
        job = "12345678-1234-4123-8123-123456789abc"
        child = "a" * 64
        source = NEW["source"]["gitSource"]
        config = copy.deepcopy({key: NEW[key] for key in ("steps", "options")})
        external = {}
        statement = {
            "_type": "https://in-toto.io/Statement/v1", "predicateType": policy.PREDICATE,
            "subject": [{"name": NEW["images"][0], "digest": {"sha256": child}}],
            "predicate": {
                "buildDefinition": {
                    "buildType": policy.BUILD_TYPE, "externalParameters": external,
                    "resolvedDependencies": [{"uri": "git+" + source["url"],
                                              "digest": {"sha1": source["revision"]}}],
                },
                "runDetails": {"builder": {"id": policy.BUILDER}, "metadata": {
                    "invocationId": "https://cloudbuild.googleapis.com/v1/projects/oldx-staging/"
                                    f"locations/asia-south1/builds/{job}"}},
            },
        }
        original = config["steps"][1]["script"]
        for replacement in (FRONTEND_ARG, "", "--build-arg BUILDKIT_SYNTAX=docker/dockerfile:1 "):
            with self.subTest(frontend=replacement):
                config["steps"][1]["script"] = original.replace(FRONTEND_ARG, replacement)
                external["buildConfig"] = base64.b64encode(json.dumps(config).encode()).decode()
                if replacement == FRONTEND_ARG:
                    policy.verify_statement(statement, NEW, child, job)
                else:
                    with self.assertRaisesRegex(policy.Stop, "SIGNED_RECIPE_MISMATCH"):
                        policy.verify_statement(statement, NEW, child, job)


if __name__ == "__main__":
    unittest.main()
