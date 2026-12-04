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

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path("/root/oldx-tools")
SDK = TOOLS / "native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
CONFIG = TOOLS / "oldx-h1b-g2-20261126-cloudsdk-config"
SYFT = TOOLS / "a2j-scanner-tools/syft"
GRYPE = TOOLS / "grype-v0.122.1/grype"
APPROVAL = "befa92e31f470d75938315eecfe7ecd1123f60ab"
STATE = Path("/root/.local/state/oldx-a3v-frontend-recovery-once-20261204")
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
        ('for principal, resource, permission in principal_checks:',
         'for principal, resource, permission in principal_checks[:4]:'),
        ('    status, _ = api.json("GET", "artifactregistry.googleapis.com", TAG_PATH)',
         '    cli_permissions(principal_checks[4:])\n'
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


def permissions(ns, checks):
    sdk_env, _ = ns["environment"](CONFIG)
    for principal, resource, permission in checks:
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
    try:
        if not all(protected(path) for path in (SDK, CONFIG, SYFT, GRYPE, STATE.parent)):
            raise ValueError("OWNER_ROOT_TOOL_OR_STATE_PATH_UNVERIFIED")
        if stat.S_IMODE(CONFIG.stat().st_mode) & 0o077:
            raise ValueError("OWNER_ROOT_PROFILE_NOT_PRIVATE")
        source = recovery_source()
        ns = {"__name__": "_approved_a3v_recovery", "__file__": str(RUNNER)}
        exec(compile(source, str(RUNNER), "exec"), ns)
        recipe = ns["decode"](ns["pinned"](ns["RECIPE"], ns["RECIPE_SHA"]))
        ns["need"](recipe["images"] == [ns["IMAGE"] + ":" + ns["TAG"]], "RECOVERY_TAG_MISMATCH")
        verify = ns["verify_and_scan"]
        ns["cli_permissions"] = lambda checks: permissions(ns, checks)
        ns["report"] = lambda *args: report(ns, *args)
        ns["verify_and_scan"] = lambda *args: verify_with_private_docker_auth(ns, verify, *args)
        sys.argv += ["--gcloud", str(SDK), "--sdk-config", str(CONFIG), "--syft", str(SYFT),
                     "--grype", str(GRYPE)]
        return ns["main"]()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("A3V_RECOVERY_STOP=ROOT_BOOTSTRAP_OR_PIN_UNAVAILABLE")
        return 1


if __name__ == "__main__":
    sys.exit(main())
