#!/usr/bin/env python3
"""Owner-side one-shot launcher for the exact approved A3V managed request."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import signal
import ssl
import stat
import subprocess
import sys
import time
import uuid
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "deployment/four-role"
RECIPE = ASSETS / "a3v-managed-gateway-build.request.json"
RECIPE_SHA = "9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929"
VERIFIER = ROOT / "scripts/step05-a3v-managed-provenance.py"
VERIFIER_SHA = "8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c"
KEY = ASSETS / "a3v-google-hosted-worker-v1.pem"
KEY_SHA = "f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877"
REPORTER = ROOT / "scripts/bajuto-task36-report.py"
REPORTER_SHA = "c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b"
APPROVAL = "311364c1b11661613024c2bf1e7c30bab90aa22a"
STATE = Path.home() / ".local/state/oldx-a3v-managed-once-20261204"
PROJECT, NUMBER, REGION = "oldx-staging", "38472235077", "asia-south1"
OWNER = "yasminparmar087@gmail.com"
BUILDER = "oldx-step04-build@oldx-staging.iam.gserviceaccount.com"
LOCATION = f"projects/{PROJECT}/locations/{REGION}"
BUILD_PATH = "/v1/" + LOCATION + "/builds"
SUBMIT_PATH = BUILD_PATH + "?projectId=" + PROJECT
SERVICE_AGENT = f"service-{NUMBER}@gcp-sa-cloudbuild.iam.gserviceaccount.com"
REPOSITORY = LOCATION + "/repositories/oldx-staging-images"
PACKAGE = REPOSITORY + "/packages/oldx-c2-gateway-h2ah"
TAG = "a3v-b116858-managed-once"
TAG_PATH = f"/v1/{PACKAGE}/tags/{TAG}"
REGISTRY = "asia-south1-docker.pkg.dev"
DOCKER_PATH = "/v2/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah"
IMAGE = REGISTRY + DOCKER_PATH.removeprefix("/v2")
BASE_REPO = "/v2/distroless/nodejs24-debian13"
BASE_CONFIG_DIGEST = "sha256:547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563"
OLD_CHILD = "sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478"
SYFT_SHA = "de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe"
GRYPE_SHA = "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"
HEX = re.compile(r"sha256:[a-f0-9]{64}")
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
ACTIVE = {"PENDING", "QUEUED", "WORKING"}
DEADLINE = 1800
CALL_TIMEOUT = 15
SMALL = 256 * 1024
LARGE = 8 * 1024 * 1024
ACCEPT = ("application/vnd.oci.image.manifest.v1+json,"
          "application/vnd.docker.distribution.manifest.v2+json")
PROJECT_RESOURCE = "//cloudresourcemanager.googleapis.com/projects/" + NUMBER
REGISTRY_RESOURCE = "//artifactregistry.googleapis.com/" + REPOSITORY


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

    def raw(self, method, host, path, body=None, *, auth=True, accept="application/json",
            cap=SMALL, timeout=CALL_TIMEOUT, blob_redirect=False):
        headers = {"Accept": accept, "Content-Type": "application/json",
                   "User-Agent": "oldx-a3v-managed-once"}
        if auth:
            headers["Authorization"] = "Bearer " + self.token
        connection = http.client.HTTPSConnection(host, context=self.context, timeout=timeout)
        previous = signal.signal(signal.SIGALRM, timeout_handler)
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            connection.request(method, path, body=body, headers=headers)
            with connection.getresponse() as response:
                status = response.status
                redirect = response.getheader("Location") if blob_redirect and status in (302, 307) else None
                data = response.read(cap + 1) if 200 <= status < 300 else b""
                need(len(data) <= cap, "API_RESPONSE_TOO_LARGE")
        except (OSError, http.client.HTTPException):
            raise Stop("API_TRANSPORT_UNCERTAIN") from None
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
            connection.close()
        if redirect is not None:
            target = urlsplit(redirect)
            need(target.scheme == "https" and target.netloc in
                 ("storage.googleapis.com", "artifactregistry.googleapis.com")
                 and target.path.startswith("/") and not target.fragment,
                 "REGISTRY_BLOB_REDIRECT_UNVERIFIED")
            path = target.path + ("?" + target.query if target.query else "")
            return self.raw("GET", target.netloc, path, auth=False, accept=accept, cap=cap)
        return status, data

    def json(self, method, host, path, body=None, **kwargs):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        status, data = self.raw(method, host, path, body, **kwargs)
        obj = decode(data) if data else {}
        need(isinstance(obj, dict), "API_RESPONSE_SHAPE_INVALID")
        return status, obj


def checked(api, method, host, path, reason, body=None, **kwargs):
    status, obj = api.json(method, host, path, body, **kwargs)
    need(status == 200, reason)
    return obj


def preflight(api, recipe):
    source = recipe["source"]["gitSource"]["revision"]
    repo_api = "/repos/yasminparmar087-ops/oldx-website"
    repo = checked(api, "GET", "api.github.com", repo_api, "GITSOURCE_REACHABILITY_UNVERIFIED", auth=False)
    commit = checked(api, "GET", "api.github.com", repo_api + "/commits/" + source,
                     "GITSOURCE_REACHABILITY_UNVERIFIED", auth=False)
    need(repo.get("private") is False and commit.get("sha") == source, "GITSOURCE_REACHABILITY_UNVERIFIED")
    for name in ("cloudbuild", "artifactregistry", "containeranalysis", "logging"):
        obj = checked(api, "GET", "serviceusage.googleapis.com",
                      f"/v1/projects/{NUMBER}/services/{name}.googleapis.com", "REQUIRED_API_UNVERIFIED")
        need(obj.get("state") == "ENABLED", "REQUIRED_API_UNVERIFIED")

    owner_project = ("cloudbuild.builds.create", "cloudbuild.builds.get", "serviceusage.services.use",
                     "containeranalysis.occurrences.get", "containeranalysis.occurrences.list")
    checks = (
        ("cloudresourcemanager.googleapis.com", f"/v1/projects/{PROJECT}:testIamPermissions", owner_project),
        ("iam.googleapis.com", f"/v1/projects/{PROJECT}/serviceAccounts/{BUILDER}:testIamPermissions",
         ("iam.serviceAccounts.actAs",)),
        ("artifactregistry.googleapis.com", f"/v1/{REPOSITORY}:testIamPermissions",
         ("artifactregistry.tags.get", "artifactregistry.repositories.downloadArtifacts",
          "artifactregistry.dockerimages.get")),
    )
    for host, path, permissions in checks:
        obj = checked(api, "POST", host, path, "SUBMITTER_OR_VERIFIER_ACCESS_UNVERIFIED",
                      {"permissions": permissions})
        need(isinstance(obj.get("permissions"), list) and set(permissions) <= set(obj["permissions"]),
             "SUBMITTER_OR_VERIFIER_ACCESS_UNVERIFIED")
    # These evaluate the existing builder; the launcher never impersonates it.
    builder_checks = [(REGISTRY_RESOURCE, f"artifactregistry.{suffix}") for suffix in (
        "repositories.uploadArtifacts", "repositories.downloadArtifacts", "tags.create", "tags.get")]
    builder_checks.append((PROJECT_RESOURCE, "logging.logEntries.create"))
    principal_checks = [(BUILDER, resource, permission) for resource, permission in builder_checks]
    principal_checks.extend((
        (SERVICE_AGENT, "//iam.googleapis.com/projects/" + PROJECT + "/serviceAccounts/" + BUILDER,
         "iam.serviceAccounts.getAccessToken"),
        (SERVICE_AGENT, PROJECT_RESOURCE, "containeranalysis.occurrences.create"),
    ))
    for principal, resource, permission in principal_checks:
        result = checked(api, "POST", "policytroubleshooter.googleapis.com",
                         "/v3/iam:troubleshoot?fields=overallAccessState", "BUILDER_ACCESS_UNVERIFIED",
                         {"accessTuple": {"principal": principal, "fullResourceName": resource,
                                          "permission": permission}})
        need(result.get("overallAccessState") == "CAN_ACCESS", "BUILDER_ACCESS_UNVERIFIED")
    status, _ = api.json("GET", "artifactregistry.googleapis.com", TAG_PATH)
    need(status == 404, "TAG_OCCUPIED_OR_ABSENCE_UNVERIFIED")


def build_id(operation):
    build = operation.get("metadata", {}).get("build", {})
    value = build.get("id", "")
    names = [prefix for project in (PROJECT, NUMBER) for prefix in (
        f"projects/{project}/locations/{REGION}/operations/",
        f"operations/build/{project}/",
    )]
    name = operation.get("name", "")
    need(isinstance(value, str) and UUID.fullmatch(value) and isinstance(name, str)
         and any(re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9_-]{1,150}", name) for prefix in names)
         and "error" not in operation, "SUBMIT_ACK_UNCERTAIN")
    if build.get("projectId") is not None:
        need(build["projectId"] == PROJECT, "SUBMIT_ACK_UNCERTAIN")
    return value


def successful_child(build, job, recipe):
    need(build.get("id") == job and build.get("projectId") == PROJECT
         and build.get("serviceAccount") == recipe["serviceAccount"]
         and build.get("sourceProvenance", {}).get("resolvedGitSource") == recipe["source"]["gitSource"]
         and build.get("images") == recipe["images"], "BUILD_SCOPE_UNVERIFIED")
    steps = build.get("steps", [])
    need(isinstance(steps, list) and len(steps) == 2 and all(
        actual.get("id") == expected["id"] and actual.get("name") == expected["name"]
        and actual.get("status") == "SUCCESS" for actual, expected in zip(steps, recipe["steps"])),
        "WORKER_SMOKE_OR_STEP_UNVERIFIED")
    outputs = build.get("results", {}).get("images", [])
    need(isinstance(outputs, list) and len(outputs) == 1 and outputs[0].get("name") == IMAGE + ":" + TAG,
         "BUILD_OUTPUT_UNVERIFIED")
    child = outputs[0].get("digest")
    need(isinstance(child, str) and HEX.fullmatch(child) and child != OLD_CHILD, "BUILD_OUTPUT_UNVERIFIED")
    return child


def submit_once(api, recipe_bytes, recipe, write, *, clock=time.monotonic, sleep=time.sleep):
    deadline = clock() + DEADLINE
    write("SUBMIT_INTENT", requestSha256=RECIPE_SHA)
    operation = checked(api, "POST", "cloudbuild.googleapis.com", SUBMIT_PATH, "SUBMIT_ACK_UNCERTAIN",
                        recipe_bytes)
    write("SUBMIT_RESPONSE", operation=operation)
    job = build_id(operation)
    write("SUBMIT_ACK", job=job)
    for index in range(60):
        if index:
            need(deadline - clock() > 30, "BUILD_POLL_DEADLINE")
            sleep(30)
        budget = deadline - clock()
        need(budget > 0, "BUILD_POLL_DEADLINE")
        build = checked(api, "GET", "cloudbuild.googleapis.com", BUILD_PATH + "/" + job,
                        "BUILD_STATUS_UNAVAILABLE", timeout=min(CALL_TIMEOUT, budget))
        need(build.get("id") == job, "BUILD_STATUS_UNAVAILABLE")
        status = build.get("status")
        if status == "SUCCESS":
            write("BUILD_TERMINAL_RESPONSE", build=build)
            child = successful_child(build, job, recipe)
            write("BUILD_SMOKE_AND_PUBLICATION_REPORTED", child=child)
            return job, child
        if status in {"FAILURE", "INTERNAL_ERROR", "TIMEOUT", "CANCELLED", "EXPIRED"}:
            write("BUILD_TERMINAL", status=status)
            raise Stop("BUILD_TERMINAL_NOT_SUCCESS")
        need(status in ACTIVE, "BUILD_STATUS_UNAVAILABLE")
    raise Stop("BUILD_POLL_LIMIT")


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


def registry_bytes(api, host, path, expected, *, public=False, accept=ACCEPT):
    status, data = api.raw("GET", host, path, auth=not public, accept=accept, blob_redirect="/blobs/" in path)
    need(status == 200 and "sha256:" + digest(data) == expected, "REGISTRY_DIGEST_READBACK_MISMATCH")
    return data


def exact_artifact(api, child):
    tag = checked(api, "GET", "artifactregistry.googleapis.com", TAG_PATH, "PUBLISHED_TAG_UNAVAILABLE")
    need(tag.get("name") == TAG_PATH.removeprefix("/v1/")
         and tag.get("version") == f"{PACKAGE}/versions/{child}", "PUBLISHED_TAG_CHILD_MISMATCH")
    manifest = registry_bytes(api, REGISTRY, DOCKER_PATH + "/manifests/" + child, child)
    obj = decode(manifest)
    need(obj.get("mediaType") in ("application/vnd.oci.image.manifest.v1+json",
                                 "application/vnd.docker.distribution.manifest.v2+json")
         and "manifests" not in obj, "DIRECT_CHILD_REQUIRED")
    config_id = obj.get("config", {}).get("digest", "")
    need(isinstance(config_id, str) and HEX.fullmatch(config_id), "CHILD_CONFIG_DIGEST_INVALID")
    config = registry_bytes(api, REGISTRY, DOCKER_PATH + "/blobs/" + config_id, config_id)
    base = registry_bytes(api, "gcr.io", BASE_REPO + "/blobs/" + BASE_CONFIG_DIGEST,
                          BASE_CONFIG_DIGEST, public=True)
    return manifest, config, base, config_id


def local_evidence(config_id, child, env, work):
    docker = "/usr/bin/docker"
    reference = IMAGE + "@" + child
    capture([docker, "pull", "--platform=linux/amd64", reference], env, 300)
    inspected = decode(capture([docker, "image", "inspect", reference], env))
    need(isinstance(inspected, list) and len(inspected) == 1 and inspected[0].get("Id") in (config_id, child)
         and reference in inspected[0].get("RepoDigests", []), "LOCAL_CHILD_CUSTODY_MISMATCH")
    cid = capture([docker, "create", "--pull=never", "--network=none", "--read-only", reference], env).strip().decode()
    need(re.fullmatch(r"[a-f0-9]{64}", cid), "CUSTODY_CONTAINER_ACK_INVALID")
    info = decode(capture([docker, "container", "inspect", cid], env))
    need(isinstance(info, list) and len(info) == 1 and info[0].get("Id") == cid
         and info[0].get("Image") in (config_id, child)
         and info[0].get("Config", {}).get("Image") == reference
         and info[0].get("State", {}).get("Status") == "created",
         "CUSTODY_CONTAINER_IDENTITY_MISMATCH")
    try:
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


def scan_summary(sbom_bytes, scan_bytes, reference, config_id, expected_db):
    sbom, scan = decode(sbom_bytes), decode(scan_bytes)
    packages, matches = sbom.get("artifacts"), scan.get("matches")
    descriptor = scan.get("descriptor", {})
    syft_version, grype_version = sbom.get("descriptor", {}).get("version"), descriptor.get("version")
    db = descriptor.get("db", {})
    db = db.get("status", db)
    source = sbom.get("source", {}).get("target", {})
    need(isinstance(packages, list) and packages and isinstance(matches, list)
         and source.get("userInput") in (reference, "docker:" + reference)
         and source.get("imageID") == config_id
         and all(isinstance(v, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v)
                 for v in (syft_version, grype_version)), "SCAN_IDENTITY_OR_METADATA_UNVERIFIED")
    built, schema = db_metadata(db, datetime.now(timezone.utc))
    need((built, schema) == expected_db, "SCAN_DB_CHANGED")
    levels = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
    counts = Counter()
    for match in matches:
        value = match.get("vulnerability", {}).get("severity")
        counts[value if value in levels else "Unknown"] += 1
    return {"packages": len(packages), "matches": len(matches), "severity": dict(counts),
            "syftVersion": syft_version, "grypeVersion": grype_version, "dbBuilt": built.isoformat(),
            "dbSchemaVersion": schema, "sbomSha256": digest(sbom_bytes), "grypeSha256": digest(scan_bytes)}


def persist_bytes(work, values):
    for name, data in values.items():
        save(work / name, data)


def verify_and_scan(api, sdk, sdk_env, env, syft, grype, work, policy, key, recipe, job, child, db, write):
    manifest, config, base, config_id = exact_artifact(api, child)
    persist_bytes(work, {"manifest.json": manifest, "config.json": config, "base-config.json": base})
    write("PRIVATE_REGISTRY_CHILD_READBACK_VERIFIED", child=child)
    print("A3V_NEW_IMMUTABLE_CHILD=" + child, flush=True)
    reference = IMAGE + "@" + child
    bundle = evidence_call([*sdk, "artifacts", "docker", "images", "describe", reference,
                            "--show-provenance", "--format=json"], sdk_env, work / "provenance.json", 60)
    statement = policy["authenticated_statement"](policy["decode"](bundle), key)
    policy["verify_statement"](statement, recipe, child.removeprefix("sha256:"), job)
    reference, (server, context) = local_evidence(config_id, child, env, work)
    policy["verify_image"](child.removeprefix("sha256:"), manifest, config, base, server, context,
                           recipe["source"]["gitSource"]["revision"])
    write("SIGNED_PROVENANCE_AND_CUSTODY_VERIFIED", child=child, envelopeSha256=digest(bundle))
    sbom_path = work / "gateway.syft.json"
    sbom = evidence_call([str(syft), "scan", "docker:" + reference, "--scope", "squashed",
                          "-o", "syft-json"], env, sbom_path, 600)
    write("SBOM_CAPTURED", hash=digest(sbom))
    scan = evidence_call([str(grype), "sbom:" + str(sbom_path), "-o", "json"], env,
                         work / "gateway.grype.json", 600)
    summary = scan_summary(sbom, scan, reference, config_id, db)
    write("SCAN_COMPLETE_SECURITY_DISPOSITION_PENDING", **summary)
    return summary


def tool_paths(args):
    sdk, config, syft, grype = (path.resolve(strict=True) for path in
                                (args.gcloud, args.sdk_config, args.syft, args.grype))
    mode = config.stat()
    need(sdk.is_file() and os.access(sdk, os.X_OK) and config.is_dir()
         and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077,
         "OWNER_NONROOT_SDK_OR_CONFIG_UNAVAILABLE")
    for path, sha in ((syft, SYFT_SHA), (grype, GRYPE_SHA)):
        need(os.access(path, os.X_OK), "PINNED_SCANNER_UNAVAILABLE")
        pinned(path, sha, 128 * 1024 * 1024)
    return sdk, config, syft, grype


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


def report(work, event_id, status, code):
    payload = {"schema": "oldx.task36.report.v1", "event_id": event_id, "stage": "A3V_STAGE1",
               "origin": "ACTUAL_LOCAL", "status": status, "exit_code": code}
    data = json.dumps(payload).encode()
    save(work / "sanitized-report.json", data)
    result = subprocess.run([sys.executable, "-I", "-B", str(REPORTER), "publish"], input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False,
                            timeout=75, check=False)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--approval", required=True)
    for option in ("gcloud", "sdk-config", "syft", "grype"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0 or args.approval != APPROVAL:
        print("A3V_STOP=NONROOT_AND_EXACT_APPROVAL_REQUIRED")
        return 1
    os.umask(0o077)
    try:
        need(not os.path.lexists(STATE), "MANAGED_ATTEMPT_ALREADY_CONSUMED")
        recipe_bytes = pinned(RECIPE, RECIPE_SHA)
        recipe = decode(recipe_bytes)
        policy, key = load_policy(), pinned(KEY, KEY_SHA)
        pinned(REPORTER, REPORTER_SHA)
        gcloud, config, syft, grype = tool_paths(args)
        sdk_env, env = environment(config)
        # This checks the separate non-root verifier path, not the earlier owner-root admission.
        daemon = capture(["/usr/bin/docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"], env, 12)
        need(daemon.strip() == b"linux/amd64", "NONROOT_VERIFIER_DOCKER_UNAVAILABLE")
        db = decode(capture([str(grype), "db", "status", "-o", "json"], env, 12))
        need(db.get("valid") is True, "EXISTING_GRYPE_DB_UNVERIFIED")
        db = db_metadata(db, datetime.now(timezone.utc))
        sdk = [str(gcloud), "--quiet", "--account=" + OWNER, "--project=" + PROJECT]
        token = capture([*sdk, "auth", "print-access-token"], sdk_env, 45).removesuffix(b"\n")
        need(re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,8192}={0,2}", token), "OWNER_SDK_AUTH_UNVERIFIED")
        api = HTTP(token.decode("ascii"))
        del token
        preflight(api, recipe)
        STATE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        STATE.mkdir(mode=0o700)  # claims the attempt before the only build POST
        parent = os.open(STATE.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except (Stop, OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, Stop) else "LOCAL_PREFLIGHT_UNAVAILABLE"
        print("A3V_STOP=" + reason)
        return 1

    event_id = str(uuid.uuid4())
    number = 0

    def write(phase, **details):
        nonlocal number
        number += 1
        save(STATE / f"{number:03d}.json", json.dumps({"phase": phase, **details}).encode())

    status, result = "HOLD", 1
    try:
        write("MANAGED_MARKER_CONSUMED", event=event_id, approval=APPROVAL)
        job, child = submit_once(api, recipe_bytes, recipe, write)
        summary = verify_and_scan(api, sdk, sdk_env, env, syft, grype, STATE, policy, key,
                                  recipe, job, child, db, write)
        print("A3V_BUILD_SMOKE_PUBLICATION_AND_PROVENANCE=VERIFIED")
        print("A3V_SCAN_SUMMARY=" + json.dumps(summary, sort_keys=True))
        print("A3V_STAGE1=HOLD_PENDING_EXACT_DIGEST_SECURITY_DISPOSITION")
    except (Stop, policy["Stop"], OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            subprocess.SubprocessError, RecursionError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, (Stop, policy["Stop"])) else "MANAGED_EVIDENCE_UNAVAILABLE"
        if reason == "BUILD_TERMINAL_NOT_SUCCESS":
            status = "FAIL"
        print("A3V_STOP=" + reason)
        try:
            write("STOP_NO_RETRY", reason=reason)
        except OSError:
            pass
    try:
        sent = report(STATE, event_id, status, result)
        print("A3V_REPORT=" + ("SENT" if sent else "PENDING_OR_UNKNOWN"))
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        print("A3V_REPORT=PENDING_OR_UNKNOWN")
    return result


if __name__ == "__main__":
    sys.exit(main())
