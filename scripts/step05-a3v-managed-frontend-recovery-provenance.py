#!/usr/bin/env python3
"""Offline, exact-digest A3V Cloud Build SLSA v1 policy."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

ASSETS = Path(__file__).resolve().parent.parent / "deployment/four-role"
RECIPE_SHA = "d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61"
KEY_SHA = "f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877"
KEY_ID = ("projects/verified-builder/locations/global/keyRings/attestor/"
          "cryptoKeys/google-hosted-worker/cryptoKeyVersions/1")
BUILDER = "https://cloudbuild.googleapis.com/GoogleHostedWorker"
BUILD_TYPE = "https://cloud.google.com/build/gcb-buildtypes/google-worker/v1"
PREDICATE = "https://slsa.dev/provenance/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
BASE_CONFIG = "547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563"
CONTEXT_SHA = "3c9b715cceaa8d7b6c8f1ba08c4434ab47cca2569762541524c6914223e56cfd"
PACKAGED_CONTEXT_SHA = "c55353c80461c7401b556a75c8baf38d87e010ba81be0a78de9ffc05ab8fbde9"
SERVER_PATH = "functions/staging-marketplace/four-role/server.mjs"
SERVER_SHA = "7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d"
HEX = re.compile(r"[a-f0-9]{64}")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")


class Stop(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Stop(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def no_constant(_):
    raise ValueError


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=no_constant)


def bounded_read(path, limit, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "EVIDENCE_FILE_INVALID")
        if private:
            need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                 "EVIDENCE_FILE_NOT_OWNER_PRIVATE")
        data = file.read(limit + 1)
    need(len(data) == info.st_size, "EVIDENCE_FILE_CHANGED")
    return data


def decode_base64(value):
    need(isinstance(value, str) and len(value) <= 4 * 1024 * 1024, "SIGNED_ENCODING_INVALID")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def verify_signature(key, payload, sig):
    kind = PAYLOAD_TYPE.encode()
    pae = b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)
    with tempfile.TemporaryDirectory(prefix="oldx-a3v-slsa-") as tmp:
        public_key = Path(tmp) / "public.key"
        signature = Path(tmp) / "signature.der"
        public_key.write_bytes(key)
        signature.write_bytes(sig)
        result = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(public_key),
             "-signature", str(signature)], input=pae, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, shell=False, check=False,
            env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null", "LC_ALL": "C"},
        )
    return result.returncode == 0


def authenticated_statement(bundle, key):
    need(digest(key) == KEY_SHA, "TRUST_KEY_PIN_MISMATCH")
    matches = []
    for entry in bundle["provenance_summary"]["provenance"]:
        envelope = entry["envelope"]
        signatures = [sig for sig in envelope["signatures"] if sig.get("keyid") == KEY_ID]
        if signatures:
            matches.append((envelope, signatures))
    need(len(matches) == 1 and len(matches[0][1]) == 1, "TRUSTED_ENVELOPE_NOT_UNIQUE")
    envelope, signatures = matches[0]
    need(envelope["payloadType"] == PAYLOAD_TYPE, "DSSE_PAYLOAD_TYPE_MISMATCH")
    payload = decode_base64(envelope["payload"])
    signature = decode_base64(signatures[0]["sig"])
    need(0 < len(signature) <= 80 and verify_signature(key, payload, signature),
         "DSSE_SIGNATURE_UNVERIFIED")
    return decode(payload)


def verify_statement(statement, recipe, child, build_id):
    need(HEX.fullmatch(child) and UUID.fullmatch(build_id), "EXPECTED_SUBJECT_OR_JOB_INVALID")
    need(statement["_type"] in ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
         and statement["predicateType"] == PREDICATE, "SLSA_SCHEMA_UNSUPPORTED")
    expected_tag, = recipe["images"]
    image_repo = expected_tag.rsplit(":", 1)[0]
    subjects = statement["subject"]
    need(isinstance(subjects, list) and len(subjects) == 1
         and subjects[0]["name"] in (expected_tag, image_repo, image_repo + "@sha256:" + child)
         and subjects[0]["digest"] == {"sha256": child}, "SIGNED_CHILD_SUBJECT_MISMATCH")
    predicate = statement["predicate"]
    definition = predicate["buildDefinition"]
    details = predicate["runDetails"]
    need(details["builder"]["id"] == BUILDER and definition["buildType"] == BUILD_TYPE,
         "SIGNED_BUILDER_MISMATCH")
    urls = tuple(f"https://cloudbuild.googleapis.com/v1/projects/{project}/locations/asia-south1/builds/{build_id}"
                 for project in ("oldx-staging", "38472235077"))
    need(details["metadata"]["invocationId"] in urls, "SIGNED_INVOCATION_MISMATCH")
    external = definition["externalParameters"]
    internal = definition.get("internalParameters", {})
    need("buildConfigSource" not in external and not external.get("substitutions")
         and not internal.get("triggerUri"), "SIGNED_EXECUTION_MODE_MISMATCH")
    signed_config = decode(decode_base64(external["buildConfig"]))
    # Fail closed on unsupported provider serialization or any unreviewed steps/options.
    need(not (signed_config.keys() - recipe.keys() - {"substitutions"})
         and signed_config["steps"] == recipe["steps"] and signed_config["options"] == recipe["options"]
         and not signed_config.get("substitutions"), "SIGNED_RECIPE_MISMATCH")
    for field in ("source", "images", "serviceAccount", "timeout", "queueTtl", "tags"):
        if field in signed_config:
            need(signed_config[field] == recipe[field], "SIGNED_RECIPE_MISMATCH")
    source = recipe["source"]["gitSource"]
    uris = ("git+" + source["url"], "git+" + source["url"] + ".git")
    matches = [dep for dep in definition["resolvedDependencies"] if dep.get("uri") in uris]
    need(len(matches) == 1 and matches[0]["digest"] == {"sha1": source["revision"]},
         "SIGNED_GIT_COMMIT_MISMATCH")
    if "sourceToBuild" in external:
        active = external["sourceToBuild"]
        need(active["repository"] in uris and active["ref"] == source["revision"]
             and active.get("dir", "") == "", "SIGNED_GIT_COMMIT_MISMATCH")


def verify_image(child, manifest_bytes, config_bytes, base_bytes, server, context, source):
    need(digest(manifest_bytes) == child and digest(base_bytes) == BASE_CONFIG,
         "IMAGE_OR_BASE_PIN_MISMATCH")
    manifest = decode(manifest_bytes)
    need(manifest["schemaVersion"] == 2 and manifest["mediaType"] in MANIFEST_TYPES
         and "manifests" not in manifest, "DIRECT_CHILD_REQUIRED")
    descriptor = manifest["config"]
    need(descriptor["digest"] == "sha256:" + digest(config_bytes)
         and descriptor["size"] == len(config_bytes), "CHILD_CONFIG_DIGEST_MISMATCH")
    config = decode(config_bytes)
    base = decode(base_bytes)
    diff_ids, base_ids = config["rootfs"]["diff_ids"], base["rootfs"]["diff_ids"]
    need(config["architecture"] == "amd64" and config["os"] == "linux"
         and isinstance(base_ids, list) and len(base_ids) > 0 and isinstance(diff_ids, list)
         and len(diff_ids) > len(base_ids) and diff_ids[:len(base_ids)] == base_ids,
         "CHILD_PLATFORM_OR_BASE_LAYERS_MISMATCH")
    runtime = config["config"]
    need(runtime["User"] == "65532:65532" and runtime["Entrypoint"] == ["/nodejs/bin/node"]
         and runtime["Cmd"] == ["functions/staging-marketplace/four-role/gateway.mjs"]
         and [x for x in runtime["Env"] if x.startswith("OLDX_H2AH_ENABLED=")] == ["OLDX_H2AH_ENABLED=false"],
         "CHILD_RUNTIME_CONTRACT_MISMATCH")
    need(digest(context) == PACKAGED_CONTEXT_SHA, "PACKAGED_CONTEXT_BYTES_MISMATCH")
    packaged = decode(context)
    inputs = packaged["inputs"]
    need(isinstance(inputs, dict) and len(inputs) == 95
         and all(isinstance(value, str) and HEX.fullmatch(value) for value in inputs.values()),
         "PACKAGED_CONTEXT_INVALID")
    inventory = "".join(f"{value}  {name}\n" for name, value in sorted(inputs.items()))
    need(packaged["v"] == 1 and packaged["role"] == "gateway"
         and packaged["sourceRevision"] == source and digest(server) == SERVER_SHA
         and digest(inventory.encode()) == CONTEXT_SHA
         and packaged["files"][SERVER_PATH] == SERVER_SHA and inputs[SERVER_PATH] == SERVER_SHA,
         "PACKAGED_SOURCE_MISMATCH")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child-sha256", required=True)
    parser.add_argument("--build-id", required=True)
    for option in ("provenance", "child-manifest", "child-config", "base-config", "packaged-server",
                   "packaged-context"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        print("A3V_PROVENANCE=HOLD_NONROOT_REQUIRED")
        return 1
    os.umask(0o077)
    try:
        recipe_bytes = bounded_read(ASSETS / "a3v-managed-gateway-frontend-recovery.request.json", 32 * 1024)
        need(digest(recipe_bytes) == RECIPE_SHA, "RECIPE_PIN_MISMATCH")
        recipe = decode(recipe_bytes)
        key = bounded_read(ASSETS / "a3v-google-hosted-worker-v1.pem", 1024)
        inputs = [bounded_read(getattr(args, opt), limit, private=True) for opt, limit in (
            ("provenance", 4 * 1024 * 1024), ("child_manifest", 256 * 1024),
            ("child_config", 256 * 1024), ("base_config", 256 * 1024),
            ("packaged_server", 64 * 1024), ("packaged_context", 256 * 1024),
        )]
        bundle, *artifact_inputs = inputs
        child = args.child_sha256
        statement = authenticated_statement(decode(bundle), key)
        verify_statement(statement, recipe, child, args.build_id)
        verify_image(child, *artifact_inputs, recipe["source"]["gitSource"]["revision"])
    except Stop as exc:
        print("A3V_PROVENANCE=HOLD_" + str(exc))
        return 1
    except (OSError, KeyError, TypeError, IndexError, ValueError, AttributeError, RecursionError,
            subprocess.SubprocessError, KeyboardInterrupt):
        print("A3V_PROVENANCE=HOLD_EVIDENCE_OR_VERIFIER_UNAVAILABLE")
        return 1
    print("A3V_PROVENANCE=SIGNED_BUILDER_RECIPE_SOURCE_AND_CHILD_VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
