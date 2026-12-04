#!/usr/bin/env python3
"""Run the exact approved recovery once on the existing owner-root WSL host."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlencode
import uuid

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path("/root/oldx-tools")
SDK = TOOLS / "native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
CONFIG = TOOLS / "oldx-h1b-g2-20261126-cloudsdk-config"
SYFT = TOOLS / "a2j-scanner-tools/syft"
GRYPE = TOOLS / "grype-v0.122.1/grype"
APPROVAL = "befa92e31f470d75938315eecfe7ecd1123f60ab"
STATE = Path("/root/.local/state/oldx-a3v-frontend-recovery-once-20261204")
PREMARKER = STATE.with_name(STATE.name + "-preflight-receipts")
BUILD_TAG = "oldx-a3v-managed-gateway-frontend-recovery-once"
TROUBLESHOOT_HOST = "policytroubleshooter.googleapis.com"
TROUBLESHOOT_PATH = "/v3/iam:troubleshoot?fields=overallAccessState"
REPORT_USER = "bajuto-dev"
RUNNER = ROOT / "scripts/step05-a3v-managed-stage1-once.py"
RUNNER_SHA = "8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070"


def recovery_source():
    data = RUNNER.read_bytes()
    if hashlib.sha256(data).hexdigest() != RUNNER_SHA:
        raise ValueError("REVIEWED_RUNNER_PIN_MISMATCH")
    source = data.decode()
    changes = (
        ('a3v-managed-gateway-build.request.json', 'a3v-managed-gateway-frontend-recovery.request.json'),
        ('9994614da0f85759cd554113980cda46fb987c168c65f13f7c0c47523a91c929',
         'd9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61'),
        ('step05-a3v-managed-provenance.py', 'step05-a3v-managed-frontend-recovery-provenance.py'),
        ('8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c',
         'fa3d0d2ddcd6a4aecb97f1fe33778a6817c11c495273829169d89e64cdb0d05c'),
        ('311364c1b11661613024c2bf1e7c30bab90aa22a', APPROVAL),
        ('Path.home() / ".local/state/oldx-a3v-managed-once-20261204"', f'Path({str(STATE)!r})'),
        ('a3v-b116858-managed-once', 'a3v-b116858-frontend-recovery-once'),
        ('os.geteuid() == 0 or args.approval != APPROVAL', 'os.geteuid() != 0 or args.approval != APPROVAL'),
        ('NONROOT_AND_EXACT_APPROVAL_REQUIRED', 'OWNER_ROOT_AND_EXACT_APPROVAL_REQUIRED'),
        ('        connection = http.client.HTTPSConnection(host, context=self.context, timeout=timeout)',
         '        trace_request(method, host, path, auth, headers)\n'
         '        connection = http.client.HTTPSConnection(host, context=self.context, timeout=timeout)'),
        ('                status = response.status', '                status = response.status\n'
         '                trace_status(status)'),
        ('        db = decode(capture(', '        trace_phase("DATABASE_STATUS")\n'
         '        db = decode(capture('),
        ('        token = capture([*sdk, "auth", "print-access-token"]',
         '        trace_phase("OWNER_AUTH")\n'
         '        token = capture([*sdk, "auth", "print-access-token"]'),
        ('        STATE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)',
         '        trace_phase("MARKER_CLAIM")\n'
         '        STATE.parent.mkdir(parents=True, mode=0o700, exist_ok=True)'),
        ('for principal, resource, permission in principal_checks:',
         'for principal, resource, permission in principal_checks[:4]:'),
        ('    status, _ = api.json("GET", "artifactregistry.googleapis.com", TAG_PATH)',
         '    cli_permissions(principal_checks[4:])\n'
         '    require_no_recovery_build(api, recipe)\n'
         '    status, _ = api.json("GET", "artifactregistry.googleapis.com", TAG_PATH)'),
        ('[str(grype), "db", "status", "-o", "json"], env, 12',
         '[str(grype), "db", "status", "-o", "json"], env, 180'),
        ('OWNER_NONROOT_SDK_OR_CONFIG_UNAVAILABLE', 'OWNER_ROOT_SDK_OR_CONFIG_UNAVAILABLE'),
        ('NONROOT_VERIFIER_DOCKER_UNAVAILABLE', 'OWNER_ROOT_VERIFIER_DOCKER_UNAVAILABLE'),
        ('sbom.get("source", {}).get("target", {})', 'sbom.get("source", {}).get("metadata", {})'),
        ('and all(isinstance(v, str) and re.fullmatch(r"[0-9]+\\.[0-9]+\\.[0-9]+", v)\n'
         '                 for v in (syft_version, grype_version))',
         'and source.get("manifestDigest", reference.rsplit("@", 1)[1]) == reference.rsplit("@", 1)[1]\n'
         '         and (syft_version, grype_version) == ("1.57.1", "0.122.1")'),
        ('write("BUILD_TERMINAL", status=status)', 'write("BUILD_TERMINAL", status=status, build=build)'),
        ('def report(work, event_id, status, code):', 'def historical_report(work, event_id, status, code):'),
    )
    for old, new in changes:
        if source.count(old) != 1:
            raise ValueError("REVIEWED_RUNNER_CONTEXT_MISMATCH")
        source = source.replace(old, new, 1)
    return source



class PreflightTrace:
    def __init__(self):
        self.rest_ordinal = 0
        self.phase("LOCAL_BOOTSTRAP")

    def phase(self, phase, ordinal=None):
        self.details = {"phase": phase, "checkOrdinal": ordinal, "httpStatus": None}

    def request(self, method, host, path, auth, headers):
        if auth and (method, host, path) == ("POST", TROUBLESHOOT_HOST, TROUBLESHOOT_PATH):
            self.rest_ordinal += 1
            self.phase("BUILDER_REST_PERMISSION", self.rest_ordinal)
            headers["x-goog-user-project"] = "oldx-staging"
        elif host == "api.github.com":
            self.phase("GITSOURCE")
        elif host == "serviceusage.googleapis.com":
            self.phase("SERVICE_API")
        elif path.endswith(":testIamPermissions"):
            self.phase("SUBMITTER_OR_VERIFIER_PERMISSION")
        elif method == "GET" and host == "cloudbuild.googleapis.com" and "/builds?" in path:
            self.phase("RECOVERY_JOB_ABSENCE")
        elif method == "GET" and host == "artifactregistry.googleapis.com" and "/tags/" in path:
            self.phase("RECOVERY_TAG_ABSENCE")

    def status(self, status):
        self.details["httpStatus"] = status


def require_no_recovery_build(ns, api, recipe):
    ns["need"](recipe["tags"] == [BUILD_TAG], "RECOVERY_BUILD_TAG_MISMATCH")
    query = urlencode({"filter": f"tags='{BUILD_TAG}'", "pageSize": "1",
                       "fields": "builds(id),nextPageToken"})
    status, data = api.raw("GET", "cloudbuild.googleapis.com", ns["BUILD_PATH"] + "?" + query)
    ns["need"](status == 200 and bool(data), "RECOVERY_JOB_PRESENT_OR_ABSENCE_UNVERIFIED")
    result = ns["decode"](data)
    ns["need"](isinstance(result, dict) and not (result.keys() - {"builds", "nextPageToken"})
               and result.get("builds", []) == [] and result.get("nextPageToken", "") == "",
               "RECOVERY_JOB_PRESENT_OR_ABSENCE_UNVERIFIED")


def report_premarker(ns, trace):
    if os.path.lexists(STATE):
        return
    event_id = str(uuid.uuid4())
    try:
        if not protected(PREMARKER.parent):
            raise OSError("PREMARKER_RECEIPT_PARENT_UNVERIFIED")
        PREMARKER.mkdir(mode=0o700, exist_ok=True)
        info = PREMARKER.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise OSError("PREMARKER_RECEIPT_DIRECTORY_UNVERIFIED")
        work = PREMARKER / event_id
        work.mkdir(mode=0o700)
        details = {**trace.details, "markerPresent": False, "status": "HOLD", "event_id": event_id}
        ns["save"](work / "preflight.json", json.dumps(details).encode())
        print("A3V_RECOVERY_PREMARKER=" + json.dumps(details, sort_keys=True), flush=True)
        sent = report(ns, work, event_id, "HOLD", 1)
        print("A3V_REPORT=" + ("SENT" if sent else "PENDING_OR_UNKNOWN"), flush=True)
    except (ns["Stop"], OSError, subprocess.SubprocessError, RuntimeError, KeyboardInterrupt):
        print("A3V_REPORT=PENDING_OR_UNKNOWN", flush=True)


def permissions(ns, trace, checks):
    sdk_env, _ = ns["environment"](CONFIG)
    for ordinal, (principal, resource, permission) in enumerate(checks, start=5):
        trace.phase("BUILDER_CLI_PERMISSION", ordinal)
        if resource == ns["PROJECT_RESOURCE"]:
            resource = "//cloudresourcemanager.googleapis.com/projects/" + ns["PROJECT"]
        output = ns["capture"]([
            str(SDK), "--quiet", "--account=" + ns["OWNER"], "--project=" + ns["PROJECT"],
            "--billing-project=" + ns["PROJECT"], "policy-intelligence", "troubleshoot-policy", "iam",
            resource, "--principal-email=" + principal, "--permission=" + permission,
            "--format=value(overallAccessState)",
        ], sdk_env, 45)
        ns["need"](output.strip() == b"CAN_ACCESS", "BUILDER_CLI_ACCESS_UNVERIFIED")


def report(ns, work, event_id, status, code):
    data = json.dumps({"schema": "oldx.task36.report.v1", "event_id": event_id,
                       "stage": "A3V_STAGE1", "origin": "ACTUAL_LOCAL",
                       "status": status, "exit_code": code}).encode()
    ns["save"](work / "sanitized-report.json", data)
    reporter = ns["pinned"](ns["REPORTER"], ns["REPORTER_SHA"]).decode()
    try:
        account = pwd.getpwnam(REPORT_USER)
    except KeyError:
        return False
    if account.pw_uid == 0 or account.pw_dir != "/home/bajuto-dev":
        return False
    result = subprocess.run([
        "/usr/sbin/runuser", "--user", REPORT_USER, "--", "/usr/bin/env", "-i",
        "HOME=" + account.pw_dir, "PATH=/usr/bin:/bin", "LC_ALL=C",
        "/usr/bin/python3", "-I", "-B", "-c", reporter, "publish",
    ], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=75, check=False)
    return result.returncode == 0


def verify_with_private_docker_auth(ns, verify, api, sdk, sdk_env, env, *args):
    token = ns["capture"]([*sdk, "auth", "print-access-token"], sdk_env, 45).strip()
    ns["need"](ns["re"].fullmatch(rb"[A-Za-z0-9._~+/-]{20,8192}={0,2}", token),
               "OWNER_SDK_AUTH_UNVERIFIED")
    api.token = token.decode("ascii")
    auth = base64.b64encode(b"oauth2accesstoken:" + token).decode("ascii")
    with tempfile.TemporaryDirectory(prefix="a3v-recovery-docker-", dir="/root") as path:
        ns["save"](Path(path) / "config.json", json.dumps(
            {"auths": {ns["REGISTRY"]: {"auth": auth}}}).encode())
        return verify(api, sdk, sdk_env, {**env, "DOCKER_CONFIG": path}, *args)


def protected(path):
    resolved = path.resolve(strict=True)
    return all(item.stat().st_uid == 0 and not item.stat().st_mode & 0o022
               for item in (resolved, *resolved.parents))


def main():
    if os.geteuid() != 0 or sys.argv[1:] != ["--approval", APPROVAL]:
        print("A3V_RECOVERY_STOP=OWNER_ROOT_AND_EXACT_APPROVAL_REQUIRED")
        return 1
    os.umask(0o077)
    os.environ["HOME"] = "/root"
    os.chdir("/")
    if os.path.lexists(STATE):
        print("A3V_RECOVERY_STOP=RECOVERY_MARKER_ALREADY_CONSUMED")
        return 1
    trace = PreflightTrace()
    try:
        source = recovery_source()
        ns = {"__name__": "_approved_a3v_recovery", "__file__": str(RUNNER)}
        exec(compile(source, str(RUNNER), "exec"), ns)
    except (OSError, ValueError):
        print("A3V_RECOVERY_STOP=REVIEWED_RUNNER_UNAVAILABLE")
        return 1
    try:
        if not all(protected(path) for path in (SDK, CONFIG, SYFT, GRYPE, STATE.parent)):
            raise ValueError("OWNER_ROOT_TOOL_OR_STATE_PATH_UNVERIFIED")
        if stat.S_IMODE(CONFIG.stat().st_mode) & 0o077:
            raise ValueError("OWNER_ROOT_PROFILE_NOT_PRIVATE")
        recipe = ns["decode"](ns["pinned"](ns["RECIPE"], ns["RECIPE_SHA"]))
        ns["need"](recipe["images"] == [ns["IMAGE"] + ":" + ns["TAG"]], "RECOVERY_TAG_MISMATCH")
        verify = ns["verify_and_scan"]
        ns["trace_phase"], ns["trace_request"], ns["trace_status"] = trace.phase, trace.request, trace.status
        ns["cli_permissions"] = lambda checks: permissions(ns, trace, checks)
        ns["require_no_recovery_build"] = lambda api, recipe: require_no_recovery_build(ns, api, recipe)
        ns["report"] = lambda *args: report(ns, *args)
        ns["verify_and_scan"] = lambda *args: verify_with_private_docker_auth(ns, verify, *args)
        sys.argv += ["--gcloud", str(SDK), "--sdk-config", str(CONFIG), "--syft", str(SYFT),
                     "--grype", str(GRYPE)]
        result = ns["main"]()
    except (ns["Stop"], OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
        print("A3V_RECOVERY_STOP=ROOT_BOOTSTRAP_OR_PIN_UNAVAILABLE")
        result = 1
    if result:
        report_premarker(ns, trace)
    return result


if __name__ == "__main__":
    sys.exit(main())
