#!/usr/bin/env python3
"""Owner-approved, one-page historical IAM Credentials audit read."""

import getpass
import http.client
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode
import warnings

PROJECT = "oldx-staging"
PROJECT_NUMBER = "38472235077"
CALLER = f"oldx-c2-web-mediator@{PROJECT}.iam.gserviceaccount.com"
WORKFLOWS_AGENT = f"service-{PROJECT_NUMBER}@gcp-sa-workflows.iam.gserviceaccount.com"
MARKER = "/root/.oldx-step05-a3o-historical-token-audit-read-once-20261203"
APPROVAL = "--a3o-owner-approved-one-historical-audit-read"
HOST = "logging.googleapis.com"
PAGE_SIZE = 10
MAX_BYTES = 65536
FIELDS = "nextPageToken,entries(protoPayload(status(code),authorizationInfo(permission,granted)))"
TARGET_PERMISSIONS = frozenset(("iam.serviceAccounts.getOpenIdToken",
                                "iam.serviceAccounts.getAccessToken"))
FILTER = f"""log_id("cloudaudit.googleapis.com/data_access")
protoPayload.serviceName="iamcredentials.googleapis.com"
protoPayload.methodName="GenerateIdToken"
timestamp >= "2026-12-03T14:15:00Z"
timestamp < "2026-12-03T14:55:00Z"
protoPayload.authenticationInfo.principalEmail="{WORKFLOWS_AGENT}"
(
  protoPayload.resourceName="projects/-/serviceAccounts/{CALLER}"
  OR protoPayload.resourceName="projects/{PROJECT}/serviceAccounts/{CALLER}"
  OR protoPayload.request.name="projects/-/serviceAccounts/{CALLER}"
  OR resource.labels.email_id="{CALLER}"
)"""


def claim_marker(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def access_token():
    # Treat getpass's echo-capable fallback as an error before it reads input.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass("Existing owner access token (hidden): ")
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]{20,8192}={0,2}", token):
        raise ValueError
    return token

def list_once(token):
    path = "/v2/entries:list?" + urlencode({"fields": FIELDS})
    body = json.dumps({"resourceNames": [f"projects/{PROJECT}"], "filter": FILTER,
                       "pageSize": PAGE_SIZE}).encode("utf-8")
    connection = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        connection.request("POST", path, body=body, headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError
            data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError
        return json.loads(data, object_pairs_hook=unique_object)
    finally:
        connection.close()


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def entry_outcome(entry):
    payload = entry.get("protoPayload")
    if not isinstance(payload, dict):
        return "UNKNOWN"
    status = payload.get("status")
    code = status.get("code") if isinstance(status, dict) else None
    if type(code) is not int:
        return "UNKNOWN"
    if code == 7:
        return "DENIED"
    if code != 0:
        return "UNKNOWN"
    checks = payload.get("authorizationInfo", [])
    if not isinstance(checks, list):
        return "UNKNOWN"
    for check in checks:
        if not isinstance(check, dict):
            return "UNKNOWN"
        permission = check.get("permission")
        if isinstance(permission, str) and permission in TARGET_PERMISSIONS:
            if check.get("granted") is not True:
                return "UNKNOWN"
    return "SUCCEEDED"


def summarize(page):
    if not isinstance(page, dict) or set(page) - {"entries", "nextPageToken"}:
        raise ValueError
    entries = page.get("entries", [])
    next_page = page.get("nextPageToken", "")
    if (not isinstance(next_page, str) or not isinstance(entries, list)
            or len(entries) > PAGE_SIZE or any(not isinstance(entry, dict) for entry in entries)):
        raise ValueError
    outcomes = [entry_outcome(entry) for entry in entries]
    if (next_page or "UNKNOWN" in outcomes or len(set(outcomes)) > 1):
        result = "AMBIGUOUS_OR_INCOMPLETE"
    elif outcomes:
        result = outcomes[0]
    else:
        result = "NO_VISIBLE_MATCH"
    return [
        f"A3O_MATCHES={len(entries)}",
        f"A3O_DENIED={outcomes.count('DENIED')}",
        f"A3O_SUCCEEDED={outcomes.count('SUCCEEDED')}",
        f"A3O_UNKNOWN={outcomes.count('UNKNOWN')}",
        f"A3O_PAGINATION_PRESENT={'YES' if next_page else 'NO'}",
        f"A3O_RESULT={result}",
    ]


def main():
    if sys.argv[1:] != [APPROVAL] or os.geteuid() != 0:
        print("A3O_STOP=ROOT_AND_EXACT_OWNER_APPROVAL_REQUIRED")
        return 1
    try:
        token = access_token()
    except (OSError, ValueError, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("A3O_STOP=HIDDEN_OWNER_CREDENTIAL_UNAVAILABLE")
        return 1
    try:
        claim_marker(MARKER)
    except FileExistsError:
        print("A3O_STOP=ONE_SHOT_ALREADY_CONSUMED")
        return 1
    except (OSError, ValueError):
        print("A3O_STOP=LOCAL_PREFLIGHT_OR_MARKER_UNAVAILABLE")
        return 1
    try:
        rows = summarize(list_once(token))
    except (OSError, ValueError, http.client.HTTPException, RecursionError, KeyboardInterrupt):
        print("A3O_RESULT=READ_UNAVAILABLE")
        return 1
    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
