#!/usr/bin/env python3
"""Future one-shot private /health check for a separately accepted Gateway revision."""

import hashlib
import os
from pathlib import Path
import re
import stat
import sys

BASELINE = "step05-post-a3o-private-off-health-once.py"
BASELINE_SHA256 = "ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b"
SERVER_SHA256 = "7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d"
WORKFLOW = "oldx-step05-a3v-gateway-off-health"
MARKER = "/root/.oldx-step05-a3v-private-off-health-once-20261203"
JOURNAL = MARKER + ".jsonl"
RECEIPT = "/root/.oldx-step05-a3v-gateway-release-accepted-20261203.json"
APPROVAL = "--owner-approved-a3v-one-private-off-health"
EXCLUSIVE = "--exclusive-workflow-and-gateway-policy-window"
RECEIPT_PIN = "--release-receipt-sha256="
HEALTH_PATH = "/health"
RECEIPT_LIMIT = 16384


def load_baseline():
    with Path(__file__).with_name(BASELINE).open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != BASELINE_SHA256:
        raise ValueError
    helpers = {"__name__": "_a3v_verified_baseline"}
    exec(compile(data, "a3v_verified_baseline", "exec"), helpers)
    return helpers


def release_inventory(receipt, prior, helpers):
    """Bind the prospective run to a new, owner-accepted immutable deployment."""
    if not isinstance(receipt, dict):
        raise ValueError
    required = {
        "schema": "oldx.step05.a3v.gateway-release-accepted.v1",
        "project": helpers["PROJECT"],
        "region": helpers["REGION"],
        "gatewayName": helpers["SERVICE_NAME"],
        "serverSha256": SERVER_SHA256,
        "platform": "linux/amd64",
        "startupPath": HEALTH_PATH,
        "securityDisposition": "OWNER_ACCEPTED_EXACT_DIGEST",
        "provenance": "INDEPENDENTLY_VERIFIED_EXACT_DIGEST",
        "deployment": "OWNER_VERIFIED_PRIVATE_OFF",
    }
    for field, value in required.items():
        if receipt.get(field) != value:
            raise ValueError
    for field, pattern in (("sourceCommit", "[a-f0-9]{40}"),
                           ("securityEvidenceSha256", "[a-f0-9]{64}"),
                           ("provenanceEvidenceSha256", "[a-f0-9]{64}")):
        value = receipt.get(field)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError
    old_image = helpers["IMAGE"]
    image = receipt.get("image")
    if (not isinstance(image, str) or image == old_image
            or not re.fullmatch(re.escape(old_image.rsplit(":", 1)[0]) + r":[a-f0-9]{64}", image)):
        raise ValueError
    inventory = helpers["gateway_identity"](receipt.get("uid"), receipt.get("generation"),
                                            receipt.get("readyRevision"), prior[3])
    if inventory[0] != prior[0] or int(inventory[1]) <= int(prior[1]) or inventory[2] == prior[2]:
        raise ValueError
    return image, inventory


def read_release(path, pin, helpers):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or not 0 < info.st_size <= RECEIPT_LIMIT):
            raise ValueError
        data = source.read(RECEIPT_LIMIT + 1)
    if len(data) != info.st_size or hashlib.sha256(data).hexdigest() != pin:
        raise ValueError
    return helpers["decode"](data)


def replace_health_path(text):
    if text.count("/healthz") != 1:
        raise ValueError
    return text.replace("/healthz", HEALTH_PATH)


def configure_attempt(helpers, image):
    baseline_source = helpers["workflow_source"]
    baseline_condition = helpers["temporary_condition"]
    baseline_gateway = helpers["gateway_snapshot"]

    def workflow_source(root):
        return replace_health_path(baseline_source(root))

    def temporary_condition(root, expiry, tag):
        condition = baseline_condition(root, expiry, tag)
        return {"title": "a3v-health-" + tag, "expression": replace_health_path(condition["expression"])}

    def gateway_snapshot(service, inventory):
        verified = baseline_gateway(service, inventory)
        probe = verified["template"]["containers"][0].get("startupProbe")
        http_get = probe.get("httpGet") if isinstance(probe, dict) else None
        helpers["require"](isinstance(http_get, dict) and http_get.get("path") == HEALTH_PATH
                           and type(http_get.get("port")) is int and http_get["port"] == 8080,
                           "A3V_STARTUP_PROBE_MISMATCH")
        return verified

    location = helpers["LOCATION"]
    workflow_name = f"{location}/workflows/{WORKFLOW}"
    workflow_path = "/v1/" + workflow_name
    helpers.update(
        IMAGE=image,
        WORKFLOW=WORKFLOW,
        WF_NAME=workflow_name,
        WF_PATH=workflow_path,
        CREATE_PATH=f"/v1/{location}/workflows?workflowId={WORKFLOW}",
        EXEC_PATH=workflow_path + "/executions",
        workflow_source=workflow_source,
        temporary_condition=temporary_condition,
        gateway_snapshot=gateway_snapshot,
    )


def main():
    args = sys.argv[1:]
    pin = args[2].removeprefix(RECEIPT_PIN) if len(args) == 3 and args[2].startswith(RECEIPT_PIN) else ""
    if (os.geteuid() != 0 or args[:2] != [APPROVAL, EXCLUSIVE]
            or not re.fullmatch(r"[a-f0-9]{64}", pin)):
        print("A3V_STOP=ROOT_EXACT_APPROVAL_EXCLUSIVE_WINDOW_AND_RELEASE_PIN_REQUIRED")
        return 1
    os.umask(0o077)
    if os.path.lexists(MARKER) or os.path.lexists(JOURNAL):
        print("A3V_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS")
        return 1
    try:
        helpers = load_baseline()
    except (OSError, ValueError, SyntaxError, KeyboardInterrupt):
        print("A3V_STOP=PINNED_BASELINE_UNAVAILABLE")
        return 1
    try:
        receipt = read_release(RECEIPT, pin, helpers)
        prior = helpers["read_inventory"](helpers["A3I_RECEIPT"])
        image, inventory = release_inventory(receipt, prior, helpers)
        configure_attempt(helpers, image)
        transport = helpers["Transport"](helpers["access_token"]())
        helpers["claim_marker"](MARKER)
        journal = helpers["Journal"](JOURNAL)
    except FileExistsError:
        print("A3V_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS")
        return 1
    except (helpers["Stop"], OSError, ValueError, RecursionError, KeyboardInterrupt):
        print("A3V_STOP=LOCAL_PREFLIGHT_OR_AUTH_UNAVAILABLE")
        return 1

    print("A3V_ONE_SHOT_MARKER=CONSUMED", flush=True)
    rows = None
    try:
        attempt = helpers["Attempt"](transport, journal, inventory)
        attempt.labels["bajuto"] = "a3v-health"
        journal.record("ATTEMPT_OPEN", schema="oldx.step05.a3v.health.v1", releaseReceiptSha256=pin)
        forward_stop, cleanup_stop = attempt.run()
        result = [row.replace("POST_A3O_", "A3V_", 1)
                  for row in attempt.summary(forward_stop, cleanup_stop)]
        journal.record("ATTEMPT_SUMMARY", summary=result)
        rows = result
    except (helpers["Stop"], OSError, ValueError, RecursionError, KeyboardInterrupt):
        pass
    finally:
        try:
            journal.close()
        except (OSError, KeyboardInterrupt):
            rows = None
    if rows is None:
        print("A3V_STOP=LOCAL_JOURNAL_OR_RUN_INCOMPLETE")
        return 1
    print("\n".join(rows))
    return 0 if attempt.health == "PASS" and forward_stop == cleanup_stop == "NONE" else 1


if __name__ == "__main__":
    sys.exit(main())
