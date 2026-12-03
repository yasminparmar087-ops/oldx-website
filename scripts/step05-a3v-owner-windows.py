#!/usr/bin/env python3
"""Resolve existing non-root WSL paths and hand off to the reviewed A3V runner."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()
RUNNER = ROOT / "scripts/step05-a3v-managed-stage1-once.py"
RUNNER_SHA = "8041388ba9ee5467885144905adbf5a8032a4a3c7c608c685bf6c659c95af070"
REPORTER = ROOT / "scripts/bajuto-task36-report.py"
REPORTER_SHA = "c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b"
APPROVAL = "311364c1b11661613024c2bf1e7c30bab90aa22a"
MARKER = HOME / ".local/state/oldx-a3v-managed-once-20261204"
HOST_HOLD = "d98378d1-f294-49df-9255-2b631d4634ef"


def matches(path, expected):
    try:
        with path.open("rb") as stream:
            return hashlib.sha256(stream.read(65537)).hexdigest() == expected
    except OSError:
        return False


def existing(variable, candidates, *, profile=False):
    override = os.getenv(variable)
    if override:
        candidates = [override]
    for entry in filter(None, candidates):
        path = Path(entry)
        # The launcher accepts only explicit absolute Linux paths.
        if not path.is_absolute():
            continue
        try:
            path = path.resolve(strict=True)
            info = path.stat()
            if profile:
                if (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                        and not info.st_mode & 0o077 and os.access(path, os.R_OK | os.X_OK)):
                    return path
                continue
            if (stat.S_ISREG(info.st_mode) and os.access(path, os.R_OK | os.X_OK)
                    and all(p.stat().st_uid in (0, os.geteuid()) and not p.stat().st_mode & 0o022
                            for p in (path, *path.parents))):
                return path
        except (OSError, RuntimeError, ValueError):
            continue
    return None


def report_hold():
    receipt = {"schema": "oldx.task36.report.v1", "event_id": HOST_HOLD,
               "stage": "A3V_STAGE1", "origin": "ACTUAL_LOCAL", "status": "HOLD", "exit_code": 1}
    try:
        subprocess.run([sys.executable, "-I", "-B", str(REPORTER), "publish"],
                       input=json.dumps(receipt).encode(), timeout=75, check=False)
    except (OSError, subprocess.SubprocessError):
        print("A3V_HOST_REPORT=PENDING_OR_UNKNOWN", flush=True)


def main():
    if os.geteuid() == 0:
        print("A3V_HOST_STOP=NONROOT_REQUIRED")
        return 1
    if not matches(REPORTER, REPORTER_SHA) or not matches(RUNNER, RUNNER_SHA):
        print("A3V_HOST_STOP=CHECKOUT_PIN_MISMATCH")
        return 1
    if os.path.lexists(MARKER):
        print("A3V_HOST_STOP=MANAGED_ATTEMPT_ALREADY_CONSUMED")
        return 1
    candidates = (
        ("gcloud", "A3V_GCLOUD", [HOME / "google-cloud-sdk/bin/gcloud",
                                 "/opt/google-cloud-sdk/bin/gcloud", shutil.which("gcloud")]),
        ("sdk-config", "A3V_SDK_CONFIG", [os.getenv("CLOUDSDK_CONFIG"), HOME / ".config/gcloud"]),
        ("syft", "A3V_SYFT", [HOME / ".local/bin/syft", shutil.which("syft")]),
        ("grype", "A3V_GRYPE", [HOME / ".local/bin/grype", shutil.which("grype")]),
    )
    args = []
    missing = []
    for flag, variable, paths in candidates:
        path = existing(variable, paths, profile=flag == "sdk-config")
        if path is None:
            missing.append(variable)
        else:
            args.extend(("--" + flag, str(path)))
    if missing:
        for item in missing:
            print("A3V_HOST_MISSING=" + item, flush=True)
        report_hold()
        return 1
    result = subprocess.run([sys.executable, "-I", "-B", str(RUNNER), "--approval", APPROVAL, *args],
                            stdin=subprocess.DEVNULL, check=False)
    # The pinned runner owns reporting once the marker exists.
    if result.returncode and not os.path.lexists(MARKER):
        report_hold()
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
