"""New build-recipe and signed-provenance policy tests. No Docker/cloud use."""

import base64
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("a3v", Path(__file__).with_name("step05-a3v-managed-provenance.py"))
a3v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a3v)
RECIPE_BYTES = (a3v.ASSETS / "a3v-managed-gateway-build.request.json").read_bytes()
RECIPE = a3v.decode(RECIPE_BYTES)
KEY = (a3v.ASSETS / "a3v-google-hosted-worker-v1.pem").read_bytes()
SOURCE = RECIPE["source"]["gitSource"]
JOB = "12345678-1234-4123-8123-123456789abc"
CHILD = "a" * 64


def encoded(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode()


def statement(config=None):
    if config is None:
        config = {field: RECIPE[field] for field in ("steps", "options")}
    return {
        "_type": "https://in-toto.io/Statement/v1", "predicateType": a3v.PREDICATE,
        "subject": [{"name": RECIPE["images"][0], "digest": {"sha256": CHILD}}],
        "predicate": {
            "buildDefinition": {"buildType": a3v.BUILD_TYPE,
                                "externalParameters": {"buildConfig": encoded(config)},
                                "resolvedDependencies": [{"uri": "git+" + SOURCE["url"] + ".git",
                                                          "digest": {"sha1": SOURCE["revision"]}}]},
            "runDetails": {"builder": {"id": a3v.BUILDER},
                           "metadata": {"invocationId": "https://cloudbuild.googleapis.com/v1/projects/"
                                       "oldx-staging/locations/asia-south1/builds/" + JOB}},
        },
    }


class TrustTests(unittest.TestCase):
    def test_pinned_recipe_bounded_single_build_and_shell_syntax(self):
        self.assertEqual(a3v.digest(RECIPE_BYTES), a3v.RECIPE_SHA)
        self.assertEqual(a3v.digest(KEY), a3v.KEY_SHA)
        self.assertEqual(SOURCE["revision"], "b1168587a1e939f60b17de9ba5624e369b539676")
        self.assertEqual(RECIPE["options"]["requestedVerifyOption"], "VERIFIED")
        self.assertEqual(RECIPE["serviceAccount"],
                         "projects/oldx-staging/serviceAccounts/oldx-step04-build@oldx-staging.iam.gserviceaccount.com")
        self.assertEqual((RECIPE["timeout"], RECIPE["queueTtl"]), ("1200s", "600s"))
        self.assertEqual(len(RECIPE["images"]), 1)
        self.assertEqual(len(RECIPE["steps"]), 2)
        for step in RECIPE["steps"]:
            self.assertRegex(step["name"], r"@sha256:[a-f0-9]{64}$")
            subprocess.run(["/bin/bash", "-n"], input=step["script"], text=True, check=True)
        build = RECIPE["steps"][1]["script"]
        self.assertEqual(build.count("docker build "), 1)
        self.assertIn("--network=none --read-only", build)
        self.assertIn("fetch(root + '/health'", build)
        self.assertNotIn("/healthz", build)
        self.assertNotIn("docker push", build)

    def test_signed_exact_recipe_direct_child_and_source_accept(self):
        a3v.verify_statement(statement(), RECIPE, CHILD, JOB)

    def test_wrong_git_source_job_subject_and_builder_stop(self):
        for version in ("source", "job", "subject", "builder"):
            candidate = statement()
            predicate = candidate["predicate"]
            if version == "source":
                predicate["buildDefinition"]["resolvedDependencies"][0]["digest"]["sha1"] = "c" * 40
            elif version == "job":
                predicate["runDetails"]["metadata"]["invocationId"] = "https://example.test/private"
            elif version == "subject":
                candidate["subject"][0]["digest"]["sha256"] = "b" * 64
            else:
                predicate["runDetails"]["builder"]["id"] = "untrusted"
            with self.subTest(version=version), self.assertRaises(a3v.Stop):
                a3v.verify_statement(candidate, RECIPE, CHILD, JOB)

    def test_omitted_or_changed_signed_inline_recipe_cannot_pass(self):
        config = copy.deepcopy({field: RECIPE[field] for field in ("steps", "options")})
        config["steps"][0]["script"] += "\nunapproved"
        for candidate in ({}, config, {**config, "availableSecrets": {}}):
            with self.subTest(candidate=list(candidate)), self.assertRaises((a3v.Stop, KeyError)):
                a3v.verify_statement(statement(candidate), RECIPE, CHILD, JOB)

    def test_exact_provider_envelope_required_before_policy(self):
        envelope = {"payloadType": a3v.PAYLOAD_TYPE, "payload": encoded(statement()),
                    "signatures": [{"keyid": a3v.KEY_ID, "sig": base64.b64encode(b"fixture").decode()}]}
        entry = {"envelope": envelope}
        with patch.object(a3v, "verify_signature", return_value=True) as signature:
            self.assertEqual(a3v.authenticated_statement(
                {"provenance_summary": {"provenance": [entry]}}, KEY), statement())
            signature.assert_called_once()
            for entries in ([], [entry, entry]):
                with self.assertRaisesRegex(a3v.Stop, "TRUSTED_ENVELOPE_NOT_UNIQUE"):
                    a3v.authenticated_statement({"provenance_summary": {"provenance": entries}}, KEY)
            with self.assertRaisesRegex(a3v.Stop, "TRUST_KEY_PIN_MISMATCH"):
                a3v.authenticated_statement({"provenance_summary": {"provenance": [entry]}}, b"bad")

    def test_openssl_pae_signature_and_tamper_rejection(self):
        payload = b'{"fixture":"synthetic"}'
        kind = a3v.PAYLOAD_TYPE.encode()
        pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)
        with tempfile.TemporaryDirectory() as tmp:
            private = str(Path(tmp) / "ephemeral.key")
            run = lambda args, **kw: subprocess.run(["/usr/bin/openssl", *args], check=True,
                                                      capture_output=True, **kw).stdout
            run(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", private])
            public = run(["pkey", "-in", private, "-pubout"])
            signature = run(["dgst", "-sha256", "-sign", private], input=pae)
            self.assertTrue(a3v.verify_signature(public, payload, signature))
            self.assertFalse(a3v.verify_signature(public, payload + b" ", signature))

    def test_exact_child_config_base_and_packaged_context(self):
        encode = lambda obj: json.dumps(obj).encode()
        base = encode({"rootfs": {"diff_ids": ["synthetic-base-layer"]}})
        server = b"synthetic server"
        inputs = {f"fixture/{i}": "b" * 64 for i in range(94)}
        inputs[a3v.SERVER_PATH] = a3v.digest(server)
        inventory = "".join(f"{h}  {name}\n" for name, h in sorted(inputs.items())).encode()
        context = encode({"role": "gateway", "v": 1, "sourceRevision": SOURCE["revision"],
                          "files": {a3v.SERVER_PATH: a3v.digest(server)}, "inputs": inputs})
        config = encode({"os": "linux", "architecture": "amd64",
                         "rootfs": {"diff_ids": ["synthetic-base-layer", "synthetic-child-layer"]},
                         "config": {"User": "65532:65532", "Entrypoint": ["/nodejs/bin/node"],
                                    "Cmd": ["functions/staging-marketplace/four-role/gateway.mjs"],
                                    "Env": ["OLDX_H2AH_ENABLED=false"]}})
        manifest = encode({"schemaVersion": 2, "mediaType": a3v.MANIFEST_TYPES[0],
                           "config": {"digest": "sha256:" + a3v.digest(config), "size": len(config)}})
        child = a3v.digest(manifest)
        with (patch.object(a3v, "BASE_CONFIG", a3v.digest(base)),
              patch.object(a3v, "SERVER_SHA", a3v.digest(server)),
              patch.object(a3v, "CONTEXT_SHA", a3v.digest(inventory)),
              patch.object(a3v, "PACKAGED_CONTEXT_SHA", a3v.digest(context))):
            a3v.verify_image(child, manifest, config, base, server, context, SOURCE["revision"])
            with self.assertRaisesRegex(a3v.Stop, "CHILD_CONFIG_DIGEST_MISMATCH"):
                a3v.verify_image(child, manifest, config + b" ", base, server, context, SOURCE["revision"])
            with self.assertRaisesRegex(a3v.Stop, "PACKAGED_SOURCE_MISMATCH"):
                a3v.verify_image(child, manifest, config, base, b"other", context, SOURCE["revision"])
            index = encode({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                            "manifests": []})
            with self.assertRaisesRegex(a3v.Stop, "DIRECT_CHILD_REQUIRED"):
                a3v.verify_image(a3v.digest(index), index, config, base, server, context, SOURCE["revision"])


if __name__ == "__main__":
    unittest.main()
