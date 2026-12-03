#!/usr/bin/env python3
"""Project the existing A3K receipt into fixed local-only diagnostic labels."""

import json
import os
import re
import stat
import sys

REPORT = "/root/.oldx-step05-a3k-failed-execution-logging-readonly-20261203.json"
MAX_BYTES = 16 * 1024 * 1024
PAYLOADS = ("textPayload", "jsonPayload", "protoPayload", "severity")
# Verbatim A3K authorization branch. This intentionally matches keys and incidental numbers.
A3K_AUTH = re.compile(r"(?<!\d)403(?!\d)|permission.?denied|forbidden|not.?authorized")
A3L_KEYS = frozenset("""
    message textPayload jsonPayload protoPayload status error details cause code reason
    body payload step stepName state @type type errorMessage
""".split())
A3L_DENIAL = re.compile(
    r"permission[ _-]?denied|permission[ _-]+[a-zA-Z_.]+[ _-]+denied|"
    r"not[ _-]?authorized|unauthorized|forbidden|authorization[ _-]?denied|access[ _-]?denied"
    r"|(?<!\d)403(?!\d)", re.I,
)
SEVERITIES = frozenset("DEFAULT DEBUG INFO NOTICE WARNING ERROR CRITICAL ALERT EMERGENCY".split())
ERROR_SEVERITIES = frozenset("ERROR CRITICAL ALERT EMERGENCY".split())
ERROR_CODES = frozenset("""
    CANCELLED UNKNOWN INVALID_ARGUMENT DEADLINE_EXCEEDED NOT_FOUND ALREADY_EXISTS
    PERMISSION_DENIED RESOURCE_EXHAUSTED FAILED_PRECONDITION ABORTED OUT_OF_RANGE
    UNIMPLEMENTED INTERNAL UNAVAILABLE DATA_LOSS UNAUTHENTICATED
""".split())
PERMISSIONS = frozenset("""
    run.routes.invoke iam.serviceAccounts.getOpenIdToken iam.serviceAccounts.getAccessToken
    iam.serviceAccounts.actAs workflows.executions.create workflows.executions.get
    workflows.workflows.get
""".split())
PERMISSION_MENTION = re.compile(
    r"(?<![\w.])(?:" + "|".join(map(re.escape, sorted(PERMISSIONS))) + r")(?![\w.])"
)
HTTP_CODES = frozenset(str(code) for code in (
    400, 401, 403, 404, 405, 408, 409, 412, 429, 500, 501, 502, 503, 504
))
REPORT_KEYS = frozenset("""
    schema project executionId workflowLogs gatewayHealthRequestLogs cloudWrites iamWrites
""".split())


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError


def read_report(path):
    # Open once and validate the same descriptor that supplies the bytes.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or stat.S_IMODE(before.st_mode) != 0o600
                or not 0 < before.st_size <= MAX_BYTES):
            raise ValueError
        data = source.read(MAX_BYTES + 1)
        after = os.fstat(source.fileno())
        if (len(data) != before.st_size or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns):
            raise ValueError
    return validate_report(json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                                      parse_constant=reject_constant))


def validate_report(report):
    if (not isinstance(report, dict) or report.keys() != REPORT_KEYS
            or report["schema"] != "bajuto.step05.a3k.readonly.v1"
            or report["project"] != "oldx-staging"
            or any(type(report[key]) is not int or report[key] != 0
                   for key in ("cloudWrites", "iamWrites"))):
        raise ValueError
    execution_id = report["executionId"]
    if not isinstance(execution_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,256}", execution_id):
        raise ValueError
    for key in ("workflowLogs", "gatewayHealthRequestLogs"):
        entries = report[key]
        if not isinstance(entries, list) or len(entries) > 35:
            raise ValueError
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError
            for name, expected in (("severity", str), ("textPayload", str),
                                   ("protoPayload", dict), ("jsonPayload", dict)):
                if name in entry and not isinstance(entry[name], expected):
                    raise ValueError
    if not report["workflowLogs"]:
        raise ValueError
    for entry in report["workflowLogs"]:
        resource = entry.get("resource")
        entry_labels = entry.get("labels")
        if (not isinstance(resource, dict)
                or resource.get("type") != "workflows.googleapis.com/Workflow"
                or not isinstance(entry_labels, dict)
                or entry_labels.get("workflows.googleapis.com/execution_id") != execution_id):
            raise ValueError
    return report


def selected_strings(value, depth=0):
    """Mirror A3L selection, including its depth, width and string caps."""
    if depth > 7:
        return
    if isinstance(value, str):
        yield value[:16000]
    elif isinstance(value, dict):
        for key, child in list(value.items())[:80]:
            if key in A3L_KEYS:
                yield from selected_strings(child, depth + 1)
    elif isinstance(value, list):
        for child in value[:30]:
            yield from selected_strings(child, depth + 1)


def authorization_hint(entry):
    serialized = json.dumps({key: entry.get(key) for key in PAYLOADS}, ensure_ascii=False)
    return bool(A3K_AUTH.search(serialized.lower()))


def inspect_payload(entry):
    sources, permissions, http_codes, error_codes = set(), set(), set(), set()
    stack = [(key, entry[key]) for key in PAYLOADS if key in entry]
    while stack:
        key, value = stack.pop()
        if A3K_AUTH.search(json.dumps(key, ensure_ascii=False).lower()):
            sources.add("KEY")
        if isinstance(value, dict):
            stack.extend(value.items())
        elif isinstance(value, list):
            stack.extend((None, child) for child in value)
        elif isinstance(value, str):
            if A3K_AUTH.search(json.dumps(value, ensure_ascii=False).lower()):
                sources.add("STRING")
            permissions.update(PERMISSION_MENTION.findall(value))
            if key in ("status", "code", "statusCode", "errorCode") and value in ERROR_CODES:
                error_codes.add(value)
            if key in ("httpStatus", "httpStatusCode", "statusCode") and value in HTTP_CODES:
                http_codes.add(value)
        elif type(value) is int:
            code = str(value)
            if A3K_AUTH.search(code):
                sources.add("NUMBER")
            if key in ("httpStatus", "httpStatusCode", "statusCode") and code in HTTP_CODES:
                http_codes.add(code)
    return sources, permissions, http_codes, error_codes


def labels(values):
    return ",".join(sorted(values)) or "NONE_OBSERVED"


def summarize(report):
    entries = report["workflowLogs"]
    hits = {entry.get("severity") if entry.get("severity") in SEVERITIES else "OTHER"
            for entry in entries if authorization_hint(entry)}
    # Also replay the exact aggregate join rather than assuming it from the per-entry scan.
    aggregate = " ".join(json.dumps({key: entry.get(key) for key in PAYLOADS},
                                    ensure_ascii=False) for entry in entries).lower()
    rows = [
        "A3M_LOCAL_ONLY=YES",
        f"A3M_WORKFLOW_LOG_ENTRIES={len(entries)}",
        f"A3M_GATEWAY_HEALTH_LOG_ENTRIES={len(report['gatewayHealthRequestLogs'])}",
        f"A3M_A3K_AGGREGATE_REPRODUCED={'YES' if A3K_AUTH.search(aggregate) else 'NO'}",
        f"A3M_A3K_HINT_SEVERITIES={labels(hits)}",
    ]
    explicit_denial = False
    for index, entry in enumerate(entries, 1):
        severity = entry.get("severity")
        selected = "\n".join(selected_strings(entry)).lower()
        sources, permissions, http_codes, error_codes = inspect_payload(entry)
        explicit_denial |= severity in ERROR_SEVERITIES and (
            "PERMISSION_DENIED" in error_codes or "403" in http_codes
        )
        rows.extend([
            f"A3M_LOG_{index}_SEVERITY={severity if severity in SEVERITIES else 'OTHER'}",
            f"A3M_LOG_{index}_A3K_HINT={'YES' if authorization_hint(entry) else 'NO'}",
            f"A3M_LOG_{index}_A3K_MATCH_KINDS={labels(sources)}",
            f"A3M_LOG_{index}_A3K_REGEX_ON_A3L_SELECTION={'YES' if A3K_AUTH.search(selected) else 'NO'}",
            f"A3M_LOG_{index}_A3L_DENIAL_SIGNAL={'YES' if A3L_DENIAL.search(selected) else 'NO'}",
            f"A3M_LOG_{index}_PERMISSION_MENTIONS={labels(permissions)}",
            f"A3M_LOG_{index}_EXPLICIT_HTTP_CODES={labels(http_codes)}",
            f"A3M_LOG_{index}_EXPLICIT_ERROR_CODES={labels(error_codes)}",
        ])
    rows.append("A3M_DENIAL_EVIDENCE=" + (
        "EXPLICIT_ERROR_ENTRY_DENIAL_SIGNAL" if explicit_denial else "INSUFFICIENT_EVIDENCE"
    ))
    rows.append("A3M_ROOT_CAUSE=INSUFFICIENT_EVIDENCE")
    return rows


def main():
    if sys.argv[1:] != ["--a3m-local-forensics-only"] or os.geteuid() != 0:
        print("A3M_STOP=ROOT_AND_EXACT_LOCAL_ONLY_ARGUMENT_REQUIRED")
        return 1
    try:
        rows = summarize(read_report(REPORT))
    except (OSError, ValueError, RecursionError, OverflowError):
        print("A3M_STOP=LOCAL_EVIDENCE_INVALID_OR_UNAVAILABLE")
        return 1
    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
