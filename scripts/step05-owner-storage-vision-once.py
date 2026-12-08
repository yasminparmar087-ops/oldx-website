#!/usr/bin/env python3
"""Owner-root execution for Issue 17 approval 7516823081."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = "yasminparmar087-ops/oldx-website"
PROJECT = "oldx-staging"
FIXTURE = "tests/integration/fixtures/step05-synthetic-32x24.webp"
SOURCE = "ff6d2847c923b035539350afac9f9362fa234421"
DIGEST = "22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c"
MODEL = "builtin/stable"
FIELDS = ("adult", "spoof", "medical", "violence", "racy")
APPROVAL = "7516823081"
ENDPOINT = "https://vision.googleapis.com/v1/images:annotate"


class Stop(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def invoke(argv, failure):
    try:
        return subprocess.run(
            argv, check=True, capture_output=True, timeout=30,
            env={**os.environ, "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"},
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Stop(failure) from exc


def request(url, token, payload=None, quota_project=None):
    headers = {"Authorization": f"Bearer {token}"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if quota_project:
        headers["x-goog-user-project"] = quota_project
    req = urllib.request.Request(
        url, data=None if payload is None else json.dumps(payload).encode(), headers=headers,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=20) as response:
            return response.status, response.read(262144)
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.read(262144)


def check_json(url, token, failure, payload=None):
    try:
        status, data = request(url, token, payload)
        if status == 200:
            result = json.loads(data)
            if isinstance(result, dict):
                return result
    except (OSError, ValueError):
        pass
    raise Stop(failure)


def write_json(path, obj):
    with path.open("x") as output:
        json.dump(obj, output, sort_keys=True, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def storage_review():
    print("Review the retained policies and responses offline. Enter root-owned private JSON file paths one at a time.")
    print("Include the project and both bucket policies, ancestry/groups, deny/PAB, and prior responses as available.")
    print("Blank ends receipt selection. Files stay on this host.")
    hashes = []
    while name := input("Private receipt path: ").strip():
        path = Path(name).expanduser().resolve()
        attrs = path.stat()
        if not path.is_relative_to(Path("/root")) or not path.is_file() or attrs.st_uid != 0 or attrs.st_mode & 0o077:
            raise Stop("STORAGE_RECEIPT_NOT_ROOT_PRIVATE")
        data = path.read_bytes()
        hashes.append(sha(data))
        print(json.dumps(json.loads(data), indent=2, ensure_ascii=True))
    claims = {}
    notes = {}
    for key, label in (
        ("legacy_list", "Legacy builder list on both buckets"),
        ("legacy_object", "Legacy builder get/create/update/delete on both reserved paths"),
        ("activation", "Publisher create and four role GETs on the exact activation path plus exclusions"),
        ("fixture", "Uploader create and Backend generation GET on the exact fixture path plus exclusions"),
        ("build_create", "Separate project build-create for intended submitter and required act-as"),
    ):
        print(label)
        answer = input("Enter VERIFIED only if retained evidence resolves the full claim, otherwise press Enter: ")
        claims[key] = "VERIFIED_BY_OWNER_REVIEWER" if answer == "VERIFIED" and hashes else "HOLD"
        notes[key] = input("Private policy references or exact evidence gap: ").strip()
        if claims[key] != "HOLD" and not notes[key]:
            claims[key] = "HOLD"
    return {"sourceHashes": hashes, "claims": claims, "privateNotes": notes}


def scan(folder, fixture, operator):
    token = invoke(["gcloud", "auth", "print-access-token", "--account", operator],
                   "EXISTING_OWNER_GOOGLE_CREDENTIAL_UNAVAILABLE").decode().strip()
    if not token or any(c.isspace() for c in token):
        raise Stop("EXISTING_OWNER_GOOGLE_CREDENTIAL_UNAVAILABLE")
    service = check_json(
        "https://serviceusage.googleapis.com/v1/projects/38472235077/services/vision.googleapis.com",
        token, "VISION_API_STATE_UNVERIFIED",
    )
    if service.get("state") != "ENABLED":
        raise Stop("VISION_API_NOT_ENABLED")
    billing = check_json(f"https://cloudbilling.googleapis.com/v1/projects/{PROJECT}/billingInfo",
                         token, "STAGING_BILLING_UNVERIFIED")
    if billing.get("billingEnabled") is not True:
        raise Stop("STAGING_BILLING_NOT_ENABLED")
    auth = check_json(
        f"https://cloudresourcemanager.googleapis.com/v1/projects/{PROJECT}:testIamPermissions",
        token, "STAGING_SERVICE_USAGE_PERMISSION_UNVERIFIED",
        {"permissions": ["serviceusage.services.use"]},
    )
    if "serviceusage.services.use" not in auth.get("permissions", []):
        raise Stop("STAGING_SERVICE_USAGE_PERMISSION_MISSING")
    print("Check oldx-staging's existing Vision request and SafeSearch feature quota/usage in the Cloud Console.")
    print("Use the existing owner access and confirm room for one request and one feature.")
    if input("Type QUOTA VERIFIED to confirm, or Enter to stop: ") != "QUOTA VERIFIED":
        raise Stop("VISION_QUOTA_HEADROOM_UNVERIFIED")

    attempt = {"startedAt": utc(), "sha256": DIGEST, "size": len(fixture), "mime": "image/webp",
               "endpoint": ENDPOINT, "model": MODEL, "policyVersion": APPROVAL, "operatorReviewer": operator}
    try:
        write_json(folder / "scan-attempt.json", attempt)
    except FileExistsError as exc:
        raise Stop("SCAN_ATTEMPT_ALREADY_CONSUMED") from exc
    payload = {"requests": [{"image": {"content": base64.b64encode(fixture).decode()},
                             "features": [{"type": "SAFE_SEARCH_DETECTION", "model": MODEL}]}]}
    record = {**attempt, "completedAt": None, "verdict": "HOLD", "allowed": False}
    try:
        status, response = request(ENDPOINT, token, payload, PROJECT)
        record.update(httpStatus=status, responseSha256=sha(response))
        with (folder / "vision-response.json").open("xb") as raw:
            raw.write(response)
        decoded = json.loads(response)
        rows = decoded.get("responses", []) if isinstance(decoded, dict) else []
        row = rows[0] if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) else {}
        signals = row.get("safeSearchAnnotation")
        if status == 200 and "error" not in row and isinstance(signals, dict):
            record["signals"] = {key: signals.get(key) for key in FIELDS}
            if all(signals.get(key) in ("VERY_UNLIKELY", "UNLIKELY") for key in FIELDS):
                record.update(verdict="ALLOW_EXACT_SYNTHETIC_BYTES", allowed=True)
            else:
                record["reason"] = "LIKELIHOOD_OUTSIDE_ALLOW_POLICY_OR_INVALID"
        else:
            record["reason"] = "API_ERROR_OR_MISSING_ANNOTATION"
    except (OSError, ValueError, TypeError):
        record["reason"] = "TRANSPORT_OR_RESPONSE_UNAVAILABLE"
    record["completedAt"] = utc()
    write_json(folder / "scan-result.json", record)
    return record


def publish(folder, text):
    path = folder / "sanitized-report.md"
    with path.open("x") as report:
        report.write(text)
    print(text)
    result = invoke(["gh", "issue", "comment", "17", "--repo", REPO, "--body-file", str(path)],
                    "GITHUB_REPORT_UNCONFIRMED_USE_SAVED_REPORT_AND_CHECK_ISSUE_FIRST")
    print(result.decode().strip())


def main():
    if os.geteuid() != 0 or Path.home() != Path("/root"):
        raise Stop("RUN_IN_OWNER_ROOT_WSL_WITH_EXISTING_CREDENTIALS")
    os.umask(0o077)
    folder = Path("/root/.local/state") / f"oldx-step05-vision-{APPROVAL}"
    folder.mkdir(parents=True, exist_ok=True)
    if (folder / "scan-attempt.json").exists() or (folder / "storage-review.json").exists():
        raise Stop("OWNER_BATCH_ALREADY_RECORDED_PRESERVE_RECEIPTS")
    fixture = invoke(["gh", "api", f"repos/{REPO}/contents/{FIXTURE}?ref={SOURCE}",
                      "-H", "Accept: application/vnd.github.raw+json"], "FROZEN_FIXTURE_UNAVAILABLE")
    if len(fixture) != 116 or sha(fixture) != DIGEST:
        raise Stop("FROZEN_FIXTURE_MISMATCH")
    operator = input("Existing approved Google account and accountable owner reviewer: ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+", operator):
        raise Stop("EXISTING_OWNER_REVIEWER_REQUIRED")
    storage = {"utc": utc(), "reviewer": operator, **storage_review()}
    storage_path = folder / "storage-review.json"
    write_json(storage_path, storage)
    result = {"verdict": "HOLD", "reason": "SCAN_NOT_DISPATCHED"}
    try:
        result = scan(folder, fixture, operator)
    except Stop as exc:
        result = {"verdict": "HOLD", "reason": str(exc)}
    body = [
        "## Step05 owner execution receipt",
        "",
        f"Approval #{APPROVAL}. Product and Production OFF.",
        "",
        f"Private offline Storage review SHA-256 `{sha(storage_path.read_bytes())}`.",
        *[f"- `{key}` — `{value}`" for key, value in storage["claims"].items()],
        "",
        f"Vision `{result['verdict']}` — `{result.get('reason', 'ALL_FIVE_ALLOWED')}`.",
        f"Fixture SHA-256 `{DIGEST}`. Model selector `{MODEL}`. Policy `{APPROVAL}`.",
    ]
    if (folder / "scan-result.json").exists():
        body.append(f"Private scan receipt SHA-256 `{sha((folder / 'scan-result.json').read_bytes())}`.")
    if "responseSha256" in result:
        body.append(f"Raw response SHA-256 `{result['responseSha256']}`.")
    body.extend(["", "Separate fixture moderation, release acceptance and cloud write gates remain in force.", ""])
    publish(folder, "\n".join(body))


if __name__ == "__main__":
    try:
        main()
    except Stop as error:
        sys.exit(f"HOLD {error}")
    except (OSError, ValueError, EOFError, KeyboardInterrupt):
        sys.exit("HOLD LOCAL_REVIEW_INTERRUPTED_OR_UNREADABLE_PRESERVE_PRIVATE_RECEIPTS")
