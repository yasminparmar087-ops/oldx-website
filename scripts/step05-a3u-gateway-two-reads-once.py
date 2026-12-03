#!/usr/bin/env python3
"""Two owner-approved Gateway diagnostics with a sanitized local receipt."""

import hashlib
import os
from pathlib import Path
import sys
from urllib.parse import urlencode

BASELINE = "step05-post-a3o-private-off-health-once.py"
BASELINE_SHA256 = "ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b"
APPROVAL = "--owner-approved-a3u-two-gateway-reads"
MARKER = "/root/.oldx-step05-a3u-gateway-two-reads-once-20261203"
JOURNAL = MARKER + ".jsonl"
WINDOW_START = "2026-12-03T16:15:00Z"
WINDOW_END = "2026-12-03T16:35:00Z"
PAGE_SIZE = 20
TIMEOUT = 15
LOG_PATH = "/v2/entries:list?" + urlencode({"fields": "entries(httpRequest(status)),nextPageToken"})
SERVICE_FIELDS = (
    "name,uid,generation,observedGeneration,ingress,defaultUriDisabled,uri,"
    "reconciling,terminalCondition(type,state),latestCreatedRevision,latestReadyRevision,"
    "trafficStatuses(revision,percent,tag),template(serviceAccount,containers(image))"
)


def load_baseline():
    with Path(__file__).with_name(BASELINE).open("rb") as file:
        data = file.read(65537)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != BASELINE_SHA256:
        raise ValueError
    # Exact pinned bytes provide the inventory reader, SDK auth, transport and local
    # receipt utilities. The baseline CLI is never invoked.
    utilities = {"__name__": "_a3u_verified_utilities"}
    exec(compile(data, "a3u_verified_utilities", "exec"), utilities)
    return utilities


def logging_body(utilities, inventory):
    root = utilities["gateway_identity"](*inventory)[3]
    log_filter = "\n".join((
        'log_id("run.googleapis.com/requests")',
        'resource.type="cloud_run_revision"',
        f'resource.labels.project_id="{utilities["PROJECT"]}"',
        f'resource.labels.location="{utilities["REGION"]}"',
        f'resource.labels.service_name="{utilities["SERVICE"]}"',
        f'timestamp >= "{WINDOW_START}"',
        f'timestamp < "{WINDOW_END}"',
        'httpRequest.requestMethod="GET"',
        f'httpRequest.requestUrl="{root}/healthz"',
    ))
    return {"resourceNames": ["projects/" + utilities["PROJECT"]],
            "filter": log_filter, "pageSize": PAGE_SIZE}


def log_summary(page):
    entries = page.get("entries", [])
    token = page.get("nextPageToken", "")
    if (page.keys() - {"entries", "nextPageToken"} or not isinstance(token, str)
            or not isinstance(entries, list) or len(entries) > PAGE_SIZE):
        raise ValueError
    counts = dict.fromkeys(("HTTP_404", "HTTP_2XX", "OTHER_HTTP", "STATUS_UNKNOWN"), 0)
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError
        request = item.get("httpRequest")
        status = request.get("status") if isinstance(request, dict) else None
        if type(status) is not int or not 100 <= status <= 599:
            category = "STATUS_UNKNOWN"
        elif status == 404:
            category = "HTTP_404"
        elif 200 <= status <= 299:
            category = "HTTP_2XX"
        else:
            category = "OTHER_HTTP"
        counts[category] += 1
    return {
        "LOG_READ": "PAGE_INCOMPLETE" if token else "MATCHES_VISIBLE" if entries else "NO_VISIBLE_MATCH",
        "LOG_MATCHES": len(entries),
        "LOG_PAGINATION_PRESENT": "YES" if token else "NO",
        **{f"LOG_{key}": value for key, value in counts.items()},
    }


def mapping(value):
    return value if isinstance(value, dict) else {}


def check(value):
    return "MATCH" if value else "MISMATCH_OR_UNKNOWN"


def service_summary(service, utilities, inventory):
    uid, generation, revision, root = inventory
    if service.get("name") not in utilities["scoped_names"](utilities["SERVICE_NAME"]):
        return {"SERVICE_READ": "RESPONSE_IDENTITY_MISMATCH"}

    revision_name = utilities["scoped_revision"]
    ready = mapping(service.get("terminalCondition"))
    traffic = service.get("trafficStatuses")
    target = mapping(traffic[0]) if isinstance(traffic, list) and len(traffic) == 1 else {}
    template = mapping(service.get("template"))
    containers = template.get("containers")
    container = mapping(containers[0]) if isinstance(containers, list) and len(containers) == 1 else {}
    uri = service.get("uri")
    url_matches = isinstance(uri, str) and uri.removesuffix("/") == root
    disabled = service.get("defaultUriDisabled", False)
    return {
        "SERVICE_READ": "COMPLETE",
        "INGRESS_INTERNAL_ONLY": check(service.get("ingress") == "INGRESS_TRAFFIC_INTERNAL_ONLY"),
        "DEFAULT_URL": ("DISABLED" if disabled is True else "ENABLED_MATCH"
                        if disabled is False and url_matches else "UNKNOWN_OR_MISMATCH"),
        "SERVICE_UID": check(service.get("uid") == uid),
        "RUNTIME_IDENTITY": check(template.get("serviceAccount") == utilities["GATEWAY_SA"]),
        "READY": check(service.get("reconciling", False) is False and ready.get("type") == "Ready"
                       and ready.get("state") == "CONDITION_SUCCEEDED"
                       and str(service.get("observedGeneration")) == str(service.get("generation"))
                       and service.get("generation") is not None),
        "INVENTORY_GENERATION": check(str(service.get("generation")) == generation),
        "READY_REVISION": check(revision_name(service.get("latestReadyRevision")) == revision
                                and revision_name(service.get("latestCreatedRevision")) == revision),
        "REVISION_TRAFFIC": check(revision_name(target.get("revision")) == revision
                                  and type(target.get("percent")) is int and target["percent"] == 100
                                  and not target.get("tag")),
        "PINNED_IMAGE": check(container.get("image") == utilities["IMAGE"]),
    }


def unavailable(status):
    if status in (401, 403):
        return "AUTH_OR_PERMISSION_UNAVAILABLE"
    if status == 404:
        return "NOT_FOUND_OR_NOT_VISIBLE"
    return "HTTP_UNAVAILABLE"


def run_reads(transport, journal, utilities, inventory):
    body = logging_body(utilities, inventory)
    service_path = utilities["SERVICE_PATH"] + "?" + urlencode({"fields": SERVICE_FIELDS})
    journal.record("LOG_READ_INTENT")
    try:
        status, page = transport("POST", "logging.googleapis.com", LOG_PATH, body, TIMEOUT)
        logs = log_summary(page) if status == 200 else {"LOG_READ": unavailable(status)}
    except (utilities["Stop"], OSError, ValueError, RecursionError):
        logs = {"LOG_READ": "TRANSPORT_OR_RESPONSE_UNAVAILABLE"}
    journal.record("LOG_READ_RESULT", **logs)

    journal.record("SERVICE_READ_INTENT")
    try:
        status, service = transport("GET", utilities["RUN_HOST"], service_path, None, TIMEOUT)
        config = (service_summary(service, utilities, inventory) if status == 200
                  else {"SERVICE_READ": unavailable(status)})
    except (utilities["Stop"], OSError, ValueError, RecursionError):
        config = {"SERVICE_READ": "TRANSPORT_OR_RESPONSE_UNAVAILABLE"}
    journal.record("SERVICE_READ_RESULT", **config)
    return {**logs, **config}


def main():
    if os.geteuid() != 0 or sys.argv[1:] != [APPROVAL]:
        print("A3U_STOP=ROOT_AND_EXACT_OWNER_APPROVAL_REQUIRED")
        return 1
    os.umask(0o077)
    if os.path.lexists(MARKER) or os.path.lexists(JOURNAL):
        print("A3U_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS")
        return 1
    try:
        utilities = load_baseline()
    except (OSError, ValueError, SyntaxError, KeyboardInterrupt):
        print("A3U_STOP=PINNED_UTILITIES_UNAVAILABLE")
        return 1
    try:
        inventory = utilities["read_inventory"](utilities["A3I_RECEIPT"])
        transport = utilities["Transport"](utilities["access_token"]())
        utilities["claim_marker"](MARKER)
        journal = utilities["Journal"](JOURNAL)
    except FileExistsError:
        print("A3U_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS")
        return 1
    except (utilities["Stop"], OSError, ValueError, RecursionError, KeyboardInterrupt):
        print("A3U_STOP=LOCAL_PREFLIGHT_OR_AUTH_UNAVAILABLE")
        return 1

    print("A3U_ONE_SHOT_MARKER=CONSUMED", flush=True)
    summary = None
    try:
        summary = run_reads(transport, journal, utilities, inventory)
    except (utilities["Stop"], OSError, ValueError, KeyboardInterrupt):
        pass
    finally:
        try:
            journal.close()
        except (OSError, KeyboardInterrupt):
            summary = None
    if summary is None:
        print("A3U_STOP=LOCAL_JOURNAL_OR_RUN_INCOMPLETE")
        return 1
    for label, value in summary.items():
        print(f"A3U_{label}={value}")
    return 0 if (summary["LOG_READ"] in ("MATCHES_VISIBLE", "NO_VISIBLE_MATCH")
                 and summary["SERVICE_READ"] == "COMPLETE") else 1


if __name__ == "__main__":
    sys.exit(main())
