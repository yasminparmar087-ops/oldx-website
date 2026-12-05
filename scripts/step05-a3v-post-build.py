#!/usr/bin/env python3
"""Verify the existing A3V recovery image from the owner WSL host."""

import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import resource
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "deployment/four-role"
RECIPE = ASSETS / "a3v-managed-gateway-frontend-recovery.request.json"
RECIPE_SHA = "d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61"
VERIFIER = ROOT / "scripts/step05-a3v-managed-frontend-recovery-provenance.py"
VERIFIER_SHA = "fa3d0d2ddcd6a4aecb97f1fe33778a6817c11c495273829169d89e64cdb0d05c"
KEY = ASSETS / "a3v-google-hosted-worker-v1.pem"
KEY_SHA = "f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877"
BASE_REPORTER = ROOT / "scripts/bajuto-task36-report.py"
BASE_REPORTER_SHA = "c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b"
REPORTER = ROOT / "scripts/step05-a3v-post-build-report.py"
REPORTER_SHA = "e20804fd1d5329fc18704a6796754a5bd404cdc3075c259b9569772ed29adf92"
OWNER = "yasminparmar087@gmail.com"
PROJECT, REGION = "oldx-staging", "asia-south1"
LOCATION = f"projects/{PROJECT}/locations/{REGION}"
REPOSITORY = LOCATION + "/repositories/oldx-staging-images"
PACKAGE = REPOSITORY + "/packages/oldx-c2-gateway-h2ah"
TAG = "a3v-b116858-frontend-recovery-once"
TAG_PATH = f"/v1/{PACKAGE}/tags/{TAG}"
REGISTRY = "asia-south1-docker.pkg.dev"
DOCKER_PATH = "/v2/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah"
IMAGE = REGISTRY + DOCKER_PATH.removeprefix("/v2")
BASE_CONFIG_DIGEST = "sha256:547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563"
SYFT_SHA = "de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe"
GRYPE_SHA = "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"
HEX = re.compile(r"sha256:[a-f0-9]{64}")
CALL_TIMEOUT = 15
SMALL = 256 * 1024
LARGE = 8 * 1024 * 1024
ACCEPT = ("application/vnd.oci.image.manifest.v1+json,"
          "application/vnd.docker.distribution.manifest.v2+json")


class Stop(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Stop(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected, limit=65536):
    with path.open("rb") as file:
        data = file.read(limit + 1)
    need(len(data) <= limit and digest(data) == expected, "PINNED_INPUT_MISMATCH")
    return data


def load_policy():
    data = pinned(VERIFIER, VERIFIER_SHA)
    namespace = {"__name__": "_a3v_approved_policy", "__file__": str(VERIFIER)}
    exec(compile(data, str(VERIFIER), "exec"), namespace)
    return namespace


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError
    return value


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object)


def timeout_handler(_signum, _frame):
    raise TimeoutError


class HTTP:
    def __init__(self, token):
        self.token = token
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_default_certs()

    def get(self, host, path, *, accept="application/json", cap=SMALL):
        need(host in (REGISTRY, "artifactregistry.googleapis.com"), "REGISTRY_HOST_UNVERIFIED")
        headers = {"Accept": accept, "Authorization": "Bearer " + self.token}
        timeout = CALL_TIMEOUT
        connection = http.client.HTTPSConnection(host, context=self.context, timeout=timeout)
        previous = signal.signal(signal.SIGALRM, timeout_handler)
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            connection.request("GET", path, headers=headers)
            with connection.getresponse() as response:
                status = response.status
                data = response.read(cap + 1) if 200 <= status < 300 else b""
                need(len(data) <= cap, "API_RESPONSE_TOO_LARGE")
        except (OSError, http.client.HTTPException):
            raise Stop("API_TRANSPORT_UNCERTAIN") from None
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
            connection.close()
        return status, data

def save(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def capture(argv, env, timeout=30):
    result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, shell=False, timeout=timeout, check=False)
    need(result.returncode == 0 and len(result.stdout) <= LARGE, "LOCAL_TOOL_RESULT_UNAVAILABLE")
    return result.stdout


def limit_evidence_file():
    limit = 64 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))


def evidence_call(argv, env, path, timeout):
    with path.open("xb") as file:
        result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=file,
                                stderr=subprocess.DEVNULL, shell=False, timeout=timeout, check=False,
                                preexec_fn=limit_evidence_file)
        file.flush()
        os.fsync(file.fileno())
    need(result.returncode == 0, "PRIVATE_EVIDENCE_COMMAND_FAILED")
    size = path.stat().st_size
    need(0 < size <= 64 * 1024 * 1024, "PRIVATE_EVIDENCE_SIZE_INVALID")
    return path.read_bytes()


def db_metadata(db, now):
    built, schema = db.get("built"), db.get("schemaVersion")
    need(isinstance(built, str) and re.fullmatch(r"[0-9TZ+:.\-]{10,40}", built),
         "SCAN_DB_DATE_UNVERIFIED")
    timestamp = datetime.fromisoformat(built.replace("Z", "+00:00"))
    need(timestamp.tzinfo is not None and timedelta(0) <= now - timestamp <= timedelta(days=5),
         "SCAN_DB_AGE_UNVERIFIED")
    need((type(schema) is int and 0 < schema < 100) or
         (isinstance(schema, str) and re.fullmatch(r"v?[0-9]+(?:\.[0-9]+){0,2}", schema)),
         "SCAN_DB_VERSION_UNVERIFIED")
    return timestamp, str(schema).removeprefix("v")


def verify_sbom(sbom_bytes, reference, config_id):
    sbom = decode(sbom_bytes)
    packages = sbom.get("artifacts")
    source = sbom.get("source", {}).get("metadata", {})
    need(isinstance(packages, list) and packages
         and (source.get("userInput") in (reference, "docker:" + reference)
              or reference in (source.get("repoDigests") or []))
         and source.get("imageID") == config_id
         and (source.get("os"), source.get("architecture")) == ("linux", "amd64")
         and sbom.get("descriptor", {}).get("version") == "1.57.1", "SBOM_IDENTITY_UNVERIFIED")
    if source.get("config") is not None:
        need(pinned_sbom_config(source, config_id), "SBOM_CONFIG_MISMATCH")
    return len(packages)


def scan_summary(sbom_bytes, scan_bytes, reference, config_id, expected_db):
    packages = verify_sbom(sbom_bytes, reference, config_id)
    scan = decode(scan_bytes)
    matches = scan.get("matches")
    descriptor = scan.get("descriptor", {})
    db = descriptor.get("db", {}).get("status", {})
    need(isinstance(matches, list) and descriptor.get("version") == "0.122.1"
         and db.get("valid") is True, "GRYPE_OUTPUT_UNVERIFIED")
    built, schema = db_metadata(db, datetime.now(timezone.utc))
    need((built, schema) == expected_db, "SCAN_DB_CHANGED")
    levels = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
    counts = Counter()
    for match in matches:
        value = match.get("vulnerability", {}).get("severity")
        counts[value if value in levels else "Unknown"] += 1
    return {"packages": packages, "matches": len(matches), "severity": dict(counts),
            "syftVersion": "1.57.1", "grypeVersion": "0.122.1", "dbBuilt": built.isoformat(),
            "dbSchemaVersion": schema, "sbomSha256": digest(sbom_bytes), "grypeSha256": digest(scan_bytes)}


def environment(config):
    common = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    sdk_env = {**common, "CLOUDSDK_CONFIG": str(config), "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "",
               "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE": "", "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "",
               "CLOUDSDK_CORE_LOG_HTTP": "false", "CLOUDSDK_CORE_DISABLE_PROMPTS": "true",
               "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true", "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
               "CLOUDSDK_CORE_CHECK_GCE_METADATA": "false", "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "true"}
    local = {**common, "DOCKER_HOST": "unix:///var/run/docker.sock", "SYFT_CHECK_FOR_APP_UPDATE": "false",
             "SYFT_SOURCE_IMAGE_DEFAULT_PULL_SOURCE": "docker", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
             "GRYPE_DB_AUTO_UPDATE": "false"}
    return sdk_env, local


def local_evidence(config_id, child, env, work):
    docker = "/usr/bin/docker"
    reference = IMAGE + "@" + child
    cid = capture([docker, "create", "--pull=never", "--network=none", "--read-only", reference], env).strip().decode()
    need(re.fullmatch(r"[a-f0-9]{64}", cid), "CUSTODY_CONTAINER_ACK_INVALID")
    try:
        info = decode(capture([docker, "container", "inspect", cid], env))
        need(isinstance(info, list) and len(info) == 1 and info[0].get("Id") == cid
             and info[0].get("Image") == config_id
             and info[0].get("Config", {}).get("Image") == reference
             and info[0].get("State", {}).get("Status") == "created",
             "CUSTODY_CONTAINER_IDENTITY_MISMATCH")
        files = []
        for rel, label in (
            ("functions/staging-marketplace/four-role/server.mjs", "server.mjs"),
            ("deployment/four-role/source-provenance.json", "context.json"),
        ):
            path = work / label
            capture([docker, "cp", f"{cid}:/app/{rel}", str(path)], env)
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= SMALL, "CUSTODY_FILE_INVALID")
            path.chmod(0o600)
            files.append(path.read_bytes())
    finally:
        removed = capture([docker, "rm", cid], env).strip().decode()
        need(removed == cid, "CUSTODY_CLEANUP_UNVERIFIED")
    return reference, files


def protected(path):
    resolved = path.resolve(strict=True)
    return all(item.stat().st_uid == 0 and not item.stat().st_mode & 0o022
               for item in (resolved, *resolved.parents))


HOME = Path("/root")
TOOLS = HOME / "oldx-tools"
SDK = TOOLS / "native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
CONFIG = TOOLS / "oldx-h1b-g2-20261126-cloudsdk-config"
SYFT = TOOLS / "a2j-scanner-tools/syft"
GRYPE = TOOLS / "grype-v0.122.1/grype"
APPROVAL = "befa92e31f470d75938315eecfe7ecd1123f60ab"
JOB = "9ef5610a-d0ee-4588-a778-fa0d1c7a3456"
CHILD = "sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3"
REFERENCE = IMAGE + "@" + CHILD
BASE = ("gcr.io/distroless/nodejs24-debian13@"
        "sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec")
JOURNAL = HOME / ".local/state/oldx-a3v-frontend-recovery-once-20261204"
STATE = JOURNAL.with_name("oldx-a3v-post-build-verification-20261205")
DOCKER = "/usr/bin/docker"
ARCHIVE_LIMIT = 768 * 1024 * 1024


def verify_journal(path, recipe, read):
    need(path.is_dir() and not path.is_symlink() and protected(path)
         and stat.S_IMODE(path.stat().st_mode) == 0o700, "RECOVERY_JOURNAL_UNVERIFIED")
    entries = {index: decode(read(path / f"{index:03d}.json", SMALL, private=True))
               for index in (1, 2, 4, 5, 6, 7)}
    need(entries[1].get("phase") == "MANAGED_MARKER_CONSUMED"
         and entries[1].get("approval") == APPROVAL
         and entries[2] == {"phase": "SUBMIT_INTENT", "requestSha256": RECIPE_SHA}
         and entries[4] == {"phase": "SUBMIT_ACK", "job": JOB}
         and entries[5].get("phase") == "BUILD_TERMINAL_RESPONSE"
         and entries[6] == {"phase": "BUILD_SMOKE_AND_PUBLICATION_REPORTED", "child": CHILD}
         and entries[7] == {"phase": "STOP_NO_RETRY", "reason": "REGISTRY_BLOB_REDIRECT_UNVERIFIED"},
         "RECOVERY_JOURNAL_UNVERIFIED")
    build = entries[5]["build"]
    need(build.get("status") == "SUCCESS" and build.get("id") == JOB
         and build.get("projectId") == PROJECT and build.get("serviceAccount") == recipe["serviceAccount"]
         and build.get("sourceProvenance", {}).get("resolvedGitSource") == recipe["source"]["gitSource"]
         and build.get("images") == recipe["images"] == [IMAGE + ":" + TAG],
         "RECOVERY_BUILD_SCOPE_UNVERIFIED")
    expected = [(step["id"], step["name"], "SUCCESS") for step in recipe["steps"]]
    need([(step.get("id"), step.get("name"), step.get("status")) for step in build["steps"]] == expected,
         "RECOVERY_WORKER_SMOKE_UNVERIFIED")
    outputs = build["results"]["images"]
    need(len(outputs) == 1 and outputs[0].get("name") == recipe["images"][0]
         and outputs[0].get("digest") == CHILD, "RECOVERY_BUILD_OUTPUT_UNVERIFIED")
    return build


def registry_manifest(api):
    status, data = api.get("artifactregistry.googleapis.com", TAG_PATH)
    need(status == 200, "PUBLISHED_TAG_UNAVAILABLE")
    tag = decode(data)
    need(tag.get("name") == TAG_PATH.removeprefix("/v1/")
         and tag.get("version") == f"{PACKAGE}/versions/{CHILD}", "PUBLISHED_TAG_CHILD_MISMATCH")
    status, data = api.get(REGISTRY, DOCKER_PATH + "/manifests/" + CHILD, accept=ACCEPT)
    need(status == 200, "REGISTRY_MANIFEST_UNVERIFIED")
    return data, manifest_descriptor(data)


def manifest_descriptor(data):
    need("sha256:" + digest(data) == CHILD, "REGISTRY_MANIFEST_UNVERIFIED")
    manifest = decode(data)
    need(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") in ACCEPT.split(",")
         and "manifests" not in manifest, "DIRECT_CHILD_REQUIRED")
    config = manifest["config"]
    need(isinstance(config["digest"], str) and HEX.fullmatch(config["digest"])
         and type(config["size"]) is int and 0 < config["size"] <= SMALL, "CHILD_DESCRIPTOR_UNVERIFIED")
    return config


def archive_config(file, config_id):
    key = config_id.removeprefix("sha256:")
    candidates = {f"blobs/sha256/{key}", f"{key}.json"}
    found = None
    with tarfile.open(fileobj=file, mode="r:") as image:
        for member in image:
            if member.name not in candidates:
                continue
            need(found is None and member.isfile() and 0 < member.size <= SMALL,
                 "ARCHIVED_CONFIG_SHAPE_UNVERIFIED")
            with image.extractfile(member) as config:
                found = config.read(SMALL + 1)
    need(found is not None and "sha256:" + digest(found) == config_id, "ARCHIVED_CONFIG_DIGEST_MISMATCH")
    return found


def limit_archive():
    resource.setrlimit(resource.RLIMIT_FSIZE, (ARCHIVE_LIMIT, ARCHIVE_LIMIT))


def pull_config(reference, config_id, env, work):
    capture([DOCKER, "pull", "--platform=linux/amd64", reference], env, 300)
    images = decode(capture([DOCKER, "image", "inspect", reference], env))
    need(len(images) == 1 and images[0].get("Id") == config_id
         and reference in images[0].get("RepoDigests", [])
         and (images[0].get("Os"), images[0].get("Architecture")) == ("linux", "amd64"),
         "LOCAL_DIGEST_CUSTODY_MISMATCH")
    with tempfile.TemporaryFile(dir=work) as archive:
        result = subprocess.run([DOCKER, "image", "save", config_id], env=env,
                                stdin=subprocess.DEVNULL, stdout=archive, stderr=subprocess.DEVNULL,
                                timeout=300, check=False, preexec_fn=limit_archive)
        need(result.returncode == 0 and 0 < archive.tell() <= ARCHIVE_LIMIT,
             "DOCKER_CONFIG_ARCHIVE_UNAVAILABLE")
        archive.seek(0)
        return archive_config(archive, config_id)


def pinned_sbom_config(source, config_id):
    raw = source.get("config")
    return (isinstance(raw, str) and 0 < len(raw) <= 2 * SMALL
            and "sha256:" + digest(base64.b64decode(raw, validate=True)) == config_id)


def evidence(work, name, value):
    save(work / (name + ".json"), json.dumps(value, sort_keys=True).encode())


def run_verification(work, phase):
    os.environ["HOME"] = str(HOME)
    os.chdir("/")
    policy, key = load_policy(), pinned(KEY, KEY_SHA)
    recipe = decode(pinned(RECIPE, RECIPE_SHA))
    pinned(REPORTER, REPORTER_SHA)
    pinned(BASE_REPORTER, BASE_REPORTER_SHA)
    verify_journal(JOURNAL, recipe, policy["bounded_read"])

    sdk, sdk_env, env, token = owner_tools(phase)

    phase("REGISTRY_MANIFEST")
    manifest, descriptor = registry_manifest(HTTP(token.decode("ascii")))
    save(work / "manifest.json", manifest)
    phase("SIGNED_PROVENANCE")
    bundle = evidence_call([*sdk, "artifacts", "docker", "images", "describe", REFERENCE,
                            "--show-provenance", "--format=json"], sdk_env, work / "provenance.json", 90)
    statement = policy["authenticated_statement"](policy["decode"](bundle), key)
    policy["verify_statement"](statement, recipe, CHILD.removeprefix("sha256:"), JOB)
    evidence(work, "signed-provenance-verified", {"envelopeSha256": digest(bundle), "digest": CHILD, "job": JOB})

    return verify_custody_and_scan(work, phase, policy, recipe, manifest, descriptor, env, token)


def owner_tools(phase):
    phase("TOOLS")
    need(all(protected(path) and os.access(path, os.X_OK) for path in (SDK, CONFIG, SYFT, GRYPE))
         and CONFIG.is_dir() and not CONFIG.stat().st_mode & 0o077, "OWNER_TOOL_PATH_UNVERIFIED")
    pinned(SYFT, SYFT_SHA, 128 * 1024 * 1024)
    pinned(GRYPE, GRYPE_SHA, 128 * 1024 * 1024)
    sdk_env, env = environment(CONFIG)
    sdk = [str(SDK), "--quiet", "--account=" + OWNER, "--project=" + PROJECT]
    need(capture([DOCKER, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"], env, 12).strip()
         == b"linux/amd64", "DOCKER_PLATFORM_UNVERIFIED")
    phase("OWNER_AUTH")
    token = capture([*sdk, "auth", "print-access-token"], sdk_env, 45).strip()
    need(re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,8192}={0,2}", token), "OWNER_SDK_AUTH_UNVERIFIED")

    return sdk, sdk_env, env, token


def verify_custody_and_scan(work, phase, policy, recipe, manifest, descriptor, env, token):
    phase("IMAGE_CUSTODY")
    config_id = descriptor["digest"]
    # Use Google's documented Docker digest pull. The temporary credential is scoped to
    # the exact private registry host and is removed before the public base pull or scans.
    with tempfile.TemporaryDirectory(prefix="a3v-docker-", dir=HOME) as path:
        auth = base64.b64encode(b"oauth2accesstoken:" + token).decode("ascii")
        save(Path(path) / "config.json", json.dumps({"auths": {REGISTRY: {"auth": auth}}}).encode())
        del auth, token
        config = pull_config(REFERENCE, config_id, {**env, "DOCKER_CONFIG": path}, work)
        save(work / "config.json", config)
    with tempfile.TemporaryDirectory(prefix="a3v-docker-public-", dir=HOME) as path:
        env = {**env, "DOCKER_CONFIG": path}
        base = pull_config(BASE, BASE_CONFIG_DIGEST, env, work)
        save(work / "base-config.json", base)
        _, (server, context) = local_evidence(config_id, CHILD, env, work)
        policy["verify_image"](CHILD.removeprefix("sha256:"), manifest, config, base, server, context,
                               recipe["source"]["gitSource"]["revision"])
        evidence(work, "custody-verified", {"digest": CHILD, "config": config_id, "baseConfig": BASE_CONFIG_DIGEST})

        phase("GRYPE_DB")
        db = decode(capture([str(GRYPE), "db", "status", "-o", "json"], env, 180))
        need(db.get("valid") is True, "EXISTING_GRYPE_DB_UNVERIFIED")
        db = db_metadata(db, datetime.now(timezone.utc))
        phase("SYFT_SBOM")
        sbom_path = work / "gateway.syft.json"
        sbom = evidence_call([str(SYFT), "scan", "docker:" + REFERENCE, "--scope", "squashed",
                              "-o", "syft-json"], env, sbom_path, 600)
        verify_sbom(sbom, REFERENCE, config_id)
        evidence(work, "sbom-verified", {"digest": CHILD, "sbomSha256": digest(sbom)})
        phase("GRYPE_SCAN")
        scan = evidence_call([str(GRYPE), "sbom:" + str(sbom_path), "-o", "json"], env,
                             work / "gateway.grype.json", 600)
        need(sbom_path.read_bytes() == sbom, "SCANNED_SBOM_CHANGED")
        summary = scan_summary(sbom, scan, REFERENCE, config_id, db)
    evidence(work, "scan-summary", {"digest": CHILD, **summary})
    return summary


def publish(work, event, phase, reason, summary):
    receipt = {"schema": "oldx.task36.report.v1", "event_id": event,
               "stage": "A3V_POST_BUILD", "origin": "ACTUAL_LOCAL", "status": "HOLD",
               "exit_code": 0 if summary is not None else 1, "phase": phase, "reason": reason}
    if summary is not None:
        receipt["scan"] = {key: summary[key] for key in ("packages", "matches", "severity", "sbomSha256", "grypeSha256")}
    data = json.dumps(receipt).encode()
    save(work / "sanitized-report.json", data)
    base = pinned(BASE_REPORTER, BASE_REPORTER_SHA)
    reporter = "BASE_REPORTER = " + repr(base) + "\n__file__ = 'step05-a3v-post-build-report.py'\n"
    reporter += pinned(REPORTER, REPORTER_SHA).decode()
    user = pwd.getpwnam("bajuto-dev")
    need(user.pw_uid != 0 and user.pw_dir == "/home/bajuto-dev", "REPORT_ACCOUNT_UNVERIFIED")
    result = subprocess.run(
        ["/usr/sbin/runuser", "--user", user.pw_name, "--", "/usr/bin/env", "-i", "HOME=" + user.pw_dir,
         "PATH=/usr/bin:/bin", "LC_ALL=C", "/usr/bin/python3", "-I", "-B", "-c", reporter, "publish"],
        input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=75, check=False)
    return result.returncode == 0


def main(*, state=STATE, verify=run_verification):
    if os.geteuid() != 0 or sys.argv[1:]:
        print("A3V_POST_BUILD_STOP=OWNER_ROOT_REQUIRED")
        return 1
    os.umask(0o077)
    try:
        need(protected(state.parent), "OWNER_STATE_PARENT_UNVERIFIED")
        state.mkdir(mode=0o700)
    except (OSError, Stop):
        print("A3V_POST_BUILD_STOP=CONTINUATION_ALREADY_EXISTS_OR_UNAVAILABLE")
        return 1

    event = str(uuid.uuid4())
    current = "RECOVERY_JOURNAL"

    def phase(name):
        nonlocal current
        current = name
        evidence(state, "phase-" + name, {"phase": name, "digest": CHILD, "event": event})
        print("A3V_POST_BUILD_PHASE=" + name, flush=True)

    summary = None
    try:
        phase(current)
        summary = verify(state, phase)
        current, reason = "COMPLETE", "SECURITY_DISPOSITION_PENDING"
        print("A3V_POST_BUILD_SCAN=" + json.dumps(summary, sort_keys=True), flush=True)
    except (Exception, KeyboardInterrupt) as exc:
        value = str(exc)
        reason = (value if type(exc).__name__ == "Stop" and re.fullmatch(r"[A-Z][A-Z0-9_]{2,79}", value)
                  else "EVIDENCE_UNAVAILABLE")
        print("A3V_POST_BUILD_STOP=" + reason, flush=True)
    try:
        sent = publish(state, event, current, reason, summary)
    except (OSError, Stop, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
        sent = False
    print("A3V_POST_BUILD_REPORT=" + ("SENT" if sent else "PENDING_OR_UNKNOWN"))
    print("A3V_STAGE1=HOLD PRODUCT=OFF PRODUCTION=OFF")
    return 0 if summary is not None and sent else 1


if __name__ == "__main__":
    sys.exit(main())
