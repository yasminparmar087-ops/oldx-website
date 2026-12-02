"""Publish only the four retained A2J images after explicit owner approval."""
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from step05_h2aj_four_off_images_reconciled_once_20261128 import (
    CONFIG, GCLOUD, HEX64, IMAGES, OWNER, PROJECT, PY, REGION, REGISTRY,
    REPOSITORY, ROOT, SDK, TOKEN, Stop, command, need,
)
from step05_h2v_one_existing_h2u_image_private_registry_push_once_20261127 import (
    INDEX_TYPES, MANIFEST_TYPES, MEDIA, Stop as RegistryStop, http, manifest,
)

SOURCE = "ce36252695a94b06322d087255a8709d953f59b5"
SCOPE = "oldx.stage-a2j.cached-bases.mediator-first.v1"
A2J_MARKER = ROOT / ".oldx-step05-stage-a2j-once-20261202"
MARKER = ROOT / ".oldx-step05-a2j-retained-publication-once-20261202"
APPROVAL = "--approve-four-retained-a2j-pushes-once"
MAX_TOTAL_SIZE = 2 * 1024**3
HISTORICAL_CHILDREN = {
    "sha256:01b5d063a7836e736dda0d0f7fc32a2a78ee39bcee64d3ef3ccc22de10e6cfbe",
    "sha256:921fbf4ff71b918c479e4a786868640a494c16da08e54192f25e14dc1ec4d",
    "sha256:01ae540aa88ad0e3a6888994dd41b6b02b9d934a7a1d2e455f44b194f033b941",
    "sha256:822e2592b1010bfa94a1fe5bc75003712485abae0369f5252ece3863723eb077",
}


def private_json(path, limit, digest=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0
             and stat.S_IMODE(info.st_mode) == 0o600, "PRIVATE_EVIDENCE_MODE")
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, "PRIVATE_EVIDENCE_SIZE")
    need(digest is None or hashlib.sha256(raw).hexdigest() == digest,
         "A2J_SUMMARY_HASH_MISMATCH")
    return json.loads(raw)


def verify_summary(marker, summary):
    for record in (marker, summary):
        need(record.get("scope") == SCOPE and record.get("sourceRevision") == SOURCE
             and re.fullmatch(r"[a-f0-9]{40}", record.get("approvedCodeRevision", ""))
             and record["approvedCodeRevision"] == marker["approvedCodeRevision"],
             "A2J_SOURCE_SCOPE_MISMATCH")
    need(summary.get("phase") == "COMPLETE"
         and summary.get("status") == "ALL_FOUR_LOCAL_OFF_PASS_SECURITY_HOLD"
         and summary.get("production") == "OFF" and summary.get("security") == "HOLD",
         "A2J_COMPLETION_REQUIRED")
    roles = summary["roles"]
    need(set(roles) == set(IMAGES), "A2J_EXACT_FOUR_ROLES_REQUIRED")
    for result in roles.values():
        runtime = result["runtime"]
        need(result.get("status") == "PASS" and result.get("buildExit") == 0
             and result.get("configVerified") is True
             and HEX64.fullmatch(result.get("imageId", ""))
             and re.fullmatch(r"[a-f0-9]{64}", result.get("provenanceSha256", ""))
             and runtime.get("imageId") == result["imageId"]
             and runtime.get("status") == "PASS" and runtime.get("cleanup") == "REMOVED"
             and "primaryFailure" in runtime and runtime["primaryFailure"] is None
             and runtime["shutdown"]["exit"] == 0 and runtime["shutdown"]["oom"] is False,
             "A2J_ROLE_PASS_AND_CLEANUP_REQUIRED")
    need(len({result["imageId"] for result in roles.values()}) == 4,
         "A2J_DUPLICATE_IMAGE_ID")
    return roles


def verify_image(image, expected, role, attempt):
    config = image["Config"]
    labels = config["Labels"]
    off = [entry for entry in config["Env"] if entry.startswith("OLDX_H2AH_ENABLED=")]
    need(image["Id"] == expected and image["Os"] == "linux"
         and image["Architecture"] == "amd64" and config["User"] == "65532:65532"
         and config["WorkingDir"] == "/app" and config["StopSignal"] == "SIGTERM"
         and config["Entrypoint"] == ["/nodejs/bin/node"]
         and config["Cmd"] == [f"functions/staging-marketplace/four-role/{role}.mjs"]
         and not config.get("Volumes") and not config.get("Healthcheck")
         and off == ["OLDX_H2AH_ENABLED=false"]
         and not any(re.fullmatch(r"OLDX_.*=true", value) for value in config["Env"])
         and labels.get("oldx.repair.attempt") == attempt
         and labels.get("oldx.repair.role") == role
         and labels.get("oldx.a2c.scope") == SCOPE
         and labels.get("oldx.a2c.source") == SOURCE, "LOCAL_IMAGE_SCOPE_OR_OFF_CONFIG_MISMATCH")
    need(type(image["Size"]) is int and 0 < image["Size"] <= MAX_TOTAL_SIZE,
         "LOCAL_IMAGE_SIZE_INVALID")
    return image["Size"]


def image_binding(image, select_platform):
    descriptor = image.get("Descriptor")
    if descriptor is None:
        return "config", image["Id"]
    need(descriptor.get("digest") == image["Id"], "LOCAL_DESCRIPTOR_IDENTITY_DRIFT")
    if descriptor.get("mediaType") in INDEX_TYPES:
        selected = select_platform()
        descriptor = selected.get("Descriptor") or {}
        need(selected.get("Id") == descriptor.get("digest")
             and selected.get("Config") == image["Config"]
             and selected.get("Os") == "linux" and selected.get("Architecture") == "amd64",
             "LOCAL_INDEX_CHILD_IDENTITY_DRIFT")
    need(descriptor.get("mediaType") in MANIFEST_TYPES
         and HEX64.fullmatch(descriptor.get("digest", "")), "LOCAL_CHILD_DESCRIPTOR_UNVERIFIED")
    return "manifest", descriptor["digest"]


def verify_remote(url, tag, token, binding):
    digest, tagged = manifest(url + tag, token)
    need(HEX64.fullmatch(digest) and digest not in HISTORICAL_CHILDREN,
         "REGISTRY_DIGEST_INVALID_OR_HISTORICAL")
    child, pinned = manifest(url + digest, token)
    config = pinned.get("config", {}).get("digest", "")
    expected_kind, expected_digest = binding
    need(child == digest and pinned == tagged
         and pinned.get("schemaVersion") == 2 and pinned.get("mediaType") in MANIFEST_TYPES
         and HEX64.fullmatch(config)
         and (digest if expected_kind == "manifest" else config) == expected_digest
         and isinstance(pinned.get("layers"), list) and pinned["layers"]
         and all(HEX64.fullmatch(layer.get("digest", "")) for layer in pinned["layers"]),
         "REGISTRY_CHILD_OR_CONFIG_MISMATCH")
    return digest, config


def owner_token():
    for directory in (SDK, CONFIG):
        need(directory.resolve(strict=True) == directory and directory.is_dir()
             and directory.stat().st_uid == 0, "OWNER_SDK_OR_CONFIG_UNTRUSTED")
    for executable in (GCLOUD, PY.resolve(strict=True)):
        need(executable.is_relative_to(SDK) and executable.is_file()
             and executable.stat().st_uid == 0 and os.access(executable, os.X_OK),
             "OWNER_SDK_EXECUTABLE_UNTRUSTED")
    env = {"HOME": str(ROOT), "PATH": "/usr/bin:/bin", "CLOUDSDK_CONFIG": str(CONFIG),
           "CLOUDSDK_PYTHON": str(PY), "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "1",
           "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "1",
           "CLOUDSDK_CORE_CHECK_GCE_METADATA": "false"}
    def cloud(*args):
        return command([str(GCLOUD), "--quiet", *args], env=env, timeout=35)

    need(cloud("auth", "list", "--filter=status:ACTIVE", "--format=value(account)") == OWNER
         and cloud("config", "get-value", "project") == PROJECT, "OWNER_OR_PROJECT_MISMATCH")
    token = cloud("--account=" + OWNER, "--project=" + PROJECT, "auth", "print-access-token")
    need(TOKEN.fullmatch(token), "OWNER_TOKEN_UNAVAILABLE")
    repository = f"projects/{PROJECT}/locations/{REGION}/repositories/{REPOSITORY}"
    status, body, _ = http("GET", "https://artifactregistry.googleapis.com/v1/" + repository,
                           token, "application/json")
    need(status == 200, "TARGET_REPOSITORY_UNAVAILABLE")
    info = json.loads(body)
    need(info.get("name") == repository and info.get("format") == "DOCKER",
         "TARGET_REPOSITORY_MISMATCH")
    return token


def append_receipt(stream, record):
    stream.write(json.dumps(record, sort_keys=True) + "\n")
    stream.flush()
    os.fsync(stream.fileno())


def publish(approved_hash):
    need(os.geteuid() == 0 and platform.system() == "Linux"
         and "microsoft" in platform.release().lower()
         and os.environ.get("WSL_DISTRO_NAME") == "OLDX-Ubuntu-24.04", "ROOT_OLDX_WSL_REQUIRED")
    need(not os.path.lexists(MARKER), "PUBLICATION_MARKER_CONSUMED")
    marker = private_json(A2J_MARKER, 4096)
    attempt = marker.get("attempt", "")
    need(re.fullmatch(r"[a-f0-9]{24}", attempt), "A2J_ATTEMPT_INVALID")
    directory = ROOT / ("oldx-stage-a2j-" + attempt)
    info = directory.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
         and stat.S_IMODE(info.st_mode) == 0o700, "A2J_EVIDENCE_DIRECTORY_MODE")
    roles = verify_summary(marker, private_json(directory / "summary.json", 1024**2, approved_hash))
    need(shutil.disk_usage(ROOT).free >= 4 * 1024**3, "ROOT_DISK_FLOOR")
    docker = shutil.which("docker", path="/usr/bin:/usr/local/bin")
    need(docker is not None, "LOCAL_DOCKER_REQUIRED")
    docker = Path(docker).resolve(strict=True)
    info = docker.stat()
    with docker.open("rb") as stream:
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
             and stream.read(4) == b"\x7fELF", "LOCAL_DOCKER_BINARY_UNTRUSTED")
    env = {"HOME": str(ROOT), "PATH": "/usr/bin:/bin"}
    # A clean config and explicit local socket exclude inherited endpoints and helpers.
    with TemporaryDirectory(prefix="oldx-a2j-publication-auth-", dir=ROOT) as auth_dir:
        env["DOCKER_CONFIG"] = auth_dir

        def docker_cmd(*args, timeout=30):
            return command([docker, "--host=unix:///var/run/docker.sock", *args],
                           env=env, timeout=timeout,
                           log=os.devnull if args[0] == "push" and "--help" not in args else None)

        api = docker_cmd("version", "--format", "{{.Server.APIVersion}}")
        need(re.fullmatch(r"1\.[0-9]+", api) and int(api.split(".")[1]) >= 46,
             "PLATFORM_SCOPED_PUSH_REQUIRES_API_1_46")
        need("--platform" in docker_cmd("push", "--help"), "PLATFORM_SCOPED_PUSH_CLI_REQUIRED")

        def inspect_rows(*args):
            rows = json.loads(docker_cmd("image", "inspect", *args))
            need(isinstance(rows, list) and len(rows) == 1, "LOCAL_IMAGE_NOT_UNIQUE")
            return rows[0]

        def inspect(role):
            image_id = roles[role]["imageId"]
            image = inspect_rows(image_id)
            size = verify_image(image, image_id, role, attempt)
            return size, image_binding(image, lambda: inspect_rows("--platform=linux/amd64", image_id))

        inspected = {role: inspect(role) for role in IMAGES}
        need(sum(size for size, _ in inspected.values()) <= MAX_TOTAL_SIZE, "FOUR_IMAGE_SIZE_LIMIT")
        token = owner_token()
        auth = base64.b64encode(("oauth2accesstoken:" + token).encode()).decode("ascii")
        (Path(auth_dir) / "config.json").write_text(
            json.dumps({"auths": {REGISTRY: {"auth": auth}}}), encoding="utf-8")
        tag = "a2j-" + SOURCE[:12] + "-" + secrets.token_hex(12)
        urls = {role: f"https://{REGISTRY}/v2/{target.split('/', 1)[1]}/manifests/"
                for role, target in IMAGES.items()}
        for url in urls.values():
            status, _, _ = http("GET", url + tag, token, MEDIA)
            need(status == 404, "FRESH_RELEASE_TAG_ABSENCE_UNVERIFIED")

        with MARKER.open("x", encoding="utf-8") as journal:
            append_receipt(journal, {"outcome": "CONSUMED", "sourceRevision": SOURCE,
                                     "a2jSummarySha256": approved_hash, "tag": tag})
            fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            digests = {}
            for role, target in IMAGES.items():
                need(inspect(role) == inspected[role], "LOCAL_IMAGE_CHANGED_SINCE_PREFLIGHT")
                record = roles[role]
                ref = target + ":" + tag
                append_receipt(journal, {"role": role, "ref": ref, "outcome": "ABOUT_TO_PUSH"})
                docker_cmd("tag", record["imageId"], ref)
                tagged = docker_cmd("image", "inspect", "--format", "{{.Id}}", ref)
                need(tagged == record["imageId"], "LOCAL_TAG_IDENTITY_DRIFT")
                docker_cmd("push", "--platform=linux/amd64", ref, timeout=600)
                child, config = verify_remote(urls[role], tag, token, inspected[role][1])
                need(child not in digests.values(), "REGISTRY_DUPLICATE_CHILD")
                digests[role] = child
                append_receipt(journal, {"role": role, "image": target + "@" + child,
                                         "configDigest": config, "localImageId": record["imageId"],
                                         "sourceProvenanceSha256": record["provenanceSha256"],
                                         "outcome": "DIGEST_AND_CONFIG_BOUND"})
            append_receipt(journal, {"outcome": "FOUR_PUBLISHED_SECURITY_HOLD", "digests": digests})
    print(json.dumps({"sourceRevision": SOURCE, "outcome": "FOUR_PUBLISHED_SECURITY_HOLD",
                      "digests": digests, "production": "OFF"}))


def main(args):
    if len(args) != 2 or args[0] != APPROVAL or not re.fullmatch(r"[a-f0-9]{64}", args[1]):
        print("DEFAULT_OFF_EXACT_OWNER_APPROVAL_AND_A2J_SUMMARY_HASH_REQUIRED")
        return 2
    os.umask(0o077)
    try:
        publish(args[1])
    except (Stop, RegistryStop, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        reason = str(exc) if isinstance(exc, (Stop, RegistryStop)) else type(exc).__name__
        print("STOP_NO_AUTOMATIC_RETRY", reason)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
