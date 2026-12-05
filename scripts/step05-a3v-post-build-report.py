#!/usr/bin/env python3
"""Extend the pinned Task 36 outbox for post-build-only receipts."""
import hashlib
import json
from pathlib import Path
import re
import sys

REPORTER = Path(__file__).with_name("bajuto-task36-report.py")
EXPECTED_SHA = "c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b"


POST_PHASES = {
    "RECOVERY_JOURNAL", "TOOLS", "OWNER_AUTH", "REGISTRY_MANIFEST", "SIGNED_PROVENANCE",
    "IMAGE_CUSTODY", "GRYPE_DB", "SYFT_SBOM", "GRYPE_SCAN", "COMPLETE",
}
POST_DIGEST = "sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3"
SEVERITIES = {"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}


def validate_post_build(receipt):
    complete = receipt["phase"] == "COMPLETE"
    if (receipt["phase"] not in POST_PHASES or receipt["status"] != "HOLD"
            or receipt["exit_code"] != (0 if complete else 1)
            or not isinstance(receipt["reason"], str)
            or not re.fullmatch(r"[A-Z][A-Z0-9_]{2,79}", receipt["reason"])
            or complete != (receipt["reason"] == "SECURITY_DISPOSITION_PENDING")
            or complete != ("scan" in receipt)):
        raise ValueError
    if complete:
        scan = receipt["scan"]
        def count(value):
            return type(value) is int and 0 <= value <= 10**7

        if (not isinstance(scan, dict) or set(scan) != {"packages", "matches", "severity", "sbomSha256", "grypeSha256"}
                or not all(count(scan[key]) for key in ("packages", "matches")) or scan["packages"] == 0
                or not isinstance(scan["severity"], dict) or set(scan["severity"]) - SEVERITIES
                or not all(count(value) for value in scan["severity"].values())
                or sum(scan["severity"].values()) != scan["matches"]
                or not all(isinstance(scan[key], str) and re.fullmatch(r"[0-9a-f]{64}", scan[key])
                           for key in ("sbomSha256", "grypeSha256"))):
            raise ValueError


def validate(receipt):
    expected = ns["FIELDS"] | {"phase", "reason"}
    if (not isinstance(receipt, dict) or receipt.get("stage") != "A3V_POST_BUILD"
            or set(receipt) not in (expected, expected | {"scan"}) or not isinstance(receipt["phase"], str)):
        raise ValueError
    core_validate({key: receipt[key] for key in ns["FIELDS"]})
    validate_post_build(receipt)
    return receipt


def comment(receipt):
    details = ""
    if receipt["stage"] == "A3V_POST_BUILD":
        details = f"Gateway digest `{POST_DIGEST}` · Phase `{receipt['phase']}` · Result `{receipt['reason']}`\n\n"
        if "scan" in receipt:
            scan = receipt["scan"]
            details += (f"Syft packages `{scan['packages']}` · Grype matches `{scan['matches']}` · "
                        f"Severity `{json.dumps(scan['severity'], sort_keys=True)}`\n\n"
                        f"Syft SHA256 `{scan['sbomSha256']}` · Grype SHA256 `{scan['grypeSha256']}`\n\n")
    return (
        "**Bajuto Task 36 — controlled reporting receipt**\n\n"
        f"Event ID: `{receipt['event_id']}`\n\n"
        f"Stage: `{receipt['stage']}` · Evidence: `{receipt['origin']}` · "
        f"Status: `{receipt['status']}` · Exit: `{receipt['exit_code']}`\n\n"
        + details + "Reporting only. This receipt does not grant execution approval."
    )


def load_reporter(source):
    if hashlib.sha256(source).hexdigest() != EXPECTED_SHA:
        raise ValueError
    namespace = {"__name__": "_task36_report", "__file__": str(REPORTER)}
    exec(compile(source, str(REPORTER), "exec"), namespace)
    namespace["STAGES"]["A3V_POST_BUILD"] = {"ACTUAL_LOCAL"}
    return namespace


if __name__ == "__main__":
    # Both reporting source files travel as pinned bytes across the root-to-user bridge.
    ns = load_reporter(BASE_REPORTER)
    core_validate = ns["validate"]
    ns.update(validate=validate, comment=comment)
    sys.exit(ns["main"]())
