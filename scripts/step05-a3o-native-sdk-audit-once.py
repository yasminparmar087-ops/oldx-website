#!/usr/bin/env python3
"""A3O approved audit read using the already-authenticated native Linux gcloud SDK.

No token echo, token file, Cloud configuration changes, or repeated Logging queries.
Requires the previously verified original A3O source on the same Desktop.
"""
import hashlib
import http.client
import os
from pathlib import Path
import re
import subprocess
import sys

ORIGINAL_NAME = "step05-a3o-historical-token-audit-once.py"
ORIGINAL_SHA256 = "a9a17394336920d281efb2f8a5505edb31191595bd00c21a6dcdda18c0da7a2a"
SDK = "/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
SDK_CONFIG = "/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config"
OWNER = "yasminparmar087@gmail.com"
PROJECT = "oldx-staging"
APPROVAL = "--a3o-owner-approved-one-historical-audit-read"
MAX_ORIGINAL_BYTES = 16384
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/-]{20,8192}= {0,2}\Z".replace("= ", "="))


def pinned_original():
    source = Path(__file__).with_name(ORIGINAL_NAME).read_bytes()
    if (not source or len(source) > MAX_ORIGINAL_BYTES
            or hashlib.sha256(source).hexdigest() != ORIGINAL_SHA256):
        raise ValueError("original source hash mismatch")
    scope = {"__name__": "_a3o_pinned_original"}
    exec(compile(source, "a3o_verified_source", "exec"), scope)
    if scope["PROJECT"] != PROJECT or scope["APPROVAL"] != APPROVAL:
        raise ValueError("scope mismatch")
    return scope


def sdk_token():
    if not os.path.isfile(SDK) or not os.access(SDK, os.X_OK) or not os.path.isdir(SDK_CONFIG):
        raise ValueError("native SDK or owner config missing")
    env = os.environ.copy()
    for name in ("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "CLOUDSDK_CORE_ACCOUNT",
                 "CLOUDSDK_CORE_PROJECT", "CLOUDSDK_ACTIVE_CONFIG_NAME"):
        env.pop(name, None)
    env["CLOUDSDK_CONFIG"] = SDK_CONFIG
    try:
        result = subprocess.run(
            [SDK, "--quiet", "--project=" + PROJECT, "--account=" + OWNER,
             "auth", "print-access-token"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=45, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("token acquisition unavailable") from exc
    if result.returncode != 0:
        raise ValueError("owner SDK authentication unavailable")
    token = result.stdout.strip()
    if not TOKEN_RE.fullmatch(token):
        raise ValueError("invalid token output")
    return token


def main():
    if os.geteuid() != 0 or sys.argv[1:] != [APPROVAL]:
        print("A3O_STOP=ROOT_AND_EXACT_OWNER_APPROVAL_REQUIRED")
        return 1
    try:
        orig = pinned_original()
    except (OSError, ValueError, KeyError, SyntaxError):
        print("A3O_STOP=PINNED_ORIGINAL_SOURCE_UNAVAILABLE")
        return 1

    # Never retrieve an OAuth token if the one-shot marker was already consumed.
    marker = orig["MARKER"]
    if os.path.lexists(marker):
        print("A3O_STOP=ONE_SHOT_ALREADY_CONSUMED")
        return 1
    try:
        token = sdk_token()
    except ValueError:
        print("A3O_STOP=NATIVE_SDK_OWNER_AUTH_UNAVAILABLE")
        return 1

    try:
        # Same *single* root 0600 marker used by original A3O (not a second attempt).
        orig["claim_marker"](marker)
    except FileExistsError:
        print("A3O_STOP=ONE_SHOT_ALREADY_CONSUMED")
        return 1
    except OSError:
        print("A3O_STOP=LOCAL_MARKER_UNAVAILABLE")
        return 1

    print("A3O_ONE_SHOT_MARKER=CONSUMED")
    try:
        page = orig["list_once"](token)  # exactly one POST to Logging entries:list
        del token
        rows = orig["summarize"](page)
    except (OSError, ValueError, http.client.HTTPException, RecursionError, OverflowError, KeyboardInterrupt):
        print("A3O_RESULT=READ_UNAVAILABLE_NO_RETRY")
        return 1
    print("\n".join(rows))
    print("A3O_PRODUCT_OFF_PRODUCTION_OFF_CLOUD_WRITES=0_IAM_WRITES=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
