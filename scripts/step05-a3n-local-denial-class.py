#!/usr/bin/env python3
"""Classify fixed wording in A3K's ERROR payload without emitting evidence text."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys

A3M_SHA256 = "15f9155883dd9bea59e109331e026ef43b703548e0c7c947b6498ee2da53560e"
SIGNATURES = {
    "TOKEN_ACQUISITION_DENIAL_WORDING": re.compile(
        r"\bpermission[ _-]denied (?:while|when) (?:generating|minting|obtaining) "
        r"(?:an? )?(?:oidc |openid connect )?(?:id|identity) token\b"
        r"|\bpermission ['\x22]?iam\.serviceaccounts\.getopenidtoken['\x22]? denied\b"
    ),
    "SERVICE_AUTHENTICATION_RESPONSE_WORDING": re.compile(
        r"\bthe request was not authorized to invoke this service\b"
        r"|\bthe request was not authenticated\. either allow public access or set "
        r"the proper authorization header\b"
    ),
    "SERVICE_INVOCATION_DENIAL_WORDING": re.compile(
        r"\bpermission ['\x22]?run\.routes\.invoke['\x22]? denied\b"
        r"|\bforbidden: your client does not have permission to get url from this server\b"
    ),
    "INGRESS_REFUSAL_WORDING": re.compile(
        r"\b(?:request (?:was )?(?:denied|blocked|rejected) by (?:the )?(?:cloud run )?ingress "
        r"(?:policy|settings)|ingress policy denied (?:the )?request)\b"
    ),
    "HTTP_AUTHORIZATION_RESPONSE_WORDING": re.compile(
        r"\bhttp server responded with (?:an? )?(?:error code|status code) (?:401|403)\b"
    ),
}


def pinned_reader():
    path = Path(__file__).with_name("step05-a3m-local-auth-denial-forensics.py")
    with path.open("rb") as source:
        data = source.read(32769)
    if len(data) > 32768 or hashlib.sha256(data).hexdigest() != A3M_SHA256:
        raise ValueError
    # Execute the verified bytes in memory, with A3M's CLI entry point disabled.
    reader = {"__name__": "_verified_a3m_reader"}
    exec(compile(data, "verified_a3m_reader", "exec"), reader)
    return reader


def classify(report, a3k_auth):
    matches = set()
    broad_hit = False
    pending = [
        entry[key]
        for entry in report["workflowLogs"] if entry.get("severity") == "ERROR"
        for key in ("protoPayload", "jsonPayload") if key in entry
    ]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            if not a3k_auth.search(json.dumps(value, ensure_ascii=False).lower()):
                continue
            broad_hit = True
            wording = value.lower()
            matches.update(label for label, pattern in SIGNATURES.items() if pattern.search(wording))

    if len(matches) == 1:
        return matches.pop()
    if matches:
        return "MULTIPLE_WORDING_CLASSES"
    if broad_hit:
        return "GENERIC_AUTHORIZATION_HINT"
    return "EXPECTED_ERROR_STRING_HINT_NOT_REPRODUCED"


def main():
    if sys.argv[1:] != ["--a3n-local-denial-class-only"] or os.geteuid() != 0:
        print("A3N_STOP=ROOT_AND_EXACT_LOCAL_ONLY_ARGUMENT_REQUIRED")
        return 1
    try:
        reader = pinned_reader()
        report = reader["read_report"](reader["REPORT"])
        result = classify(report, reader["A3K_AUTH"])
    except (OSError, ValueError, RecursionError, OverflowError):
        print("A3N_STOP=LOCAL_EVIDENCE_OR_PIN_INVALID")
        return 1
    if result == "EXPECTED_ERROR_STRING_HINT_NOT_REPRODUCED":
        print("A3N_STOP=EXPECTED_ERROR_STRING_HINT_NOT_REPRODUCED")
        return 1
    print("A3N_ERROR_WORDING_CLASS=" + result)
    print("A3N_ROOT_CAUSE=INSUFFICIENT_EVIDENCE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
