#!/usr/bin/env python3
"""Publish allowlisted receipts to one issue using existing non-root gh auth."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ISSUE = "repos/yasminparmar087-ops/oldx-website/issues/17/comments"
OUTBOX = Path.home() / ".local/state/oldx-task36/outbox"
GH = "/usr/bin/gh"
LIMIT = 2048
STAGES = {
    "TASK36_REPORTING_SMOKE": {"ACTUAL_LOCAL"},
    "A3V_OWNER_ADMISSION": {"OWNER_REPORTED"},
    "A3V_STAGE1": {"OWNER_REPORTED", "ACTUAL_LOCAL"},
    "TASK36_REPORTING_TEST": {"MOCKED"},
}
STATUSES = {"PASS", "HOLD", "FAIL"}
FIELDS = {"schema", "event_id", "stage", "origin", "status", "exit_code"}
EVENT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object)


def validate(receipt):
    if not isinstance(receipt, dict) or set(receipt) != FIELDS:
        raise ValueError
    if not all(isinstance(receipt[field], str) for field in FIELDS - {"exit_code"}):
        raise ValueError
    code = receipt["exit_code"]
    if (receipt["schema"] != "oldx.task36.report.v1" or not EVENT.fullmatch(receipt["event_id"])
            or receipt["stage"] not in STAGES or receipt["origin"] not in STAGES[receipt["stage"]]
            or receipt["status"] not in STATUSES or type(code) is not int or not 0 <= code <= 255
            or (receipt["status"] == "PASS" and code != 0)
            or (receipt["status"] == "FAIL" and code == 0)
            or (receipt["stage"] == "TASK36_REPORTING_SMOKE"
                and (receipt["status"] != "PASS" or code != 0))):
        raise ValueError
    return receipt


def comment(receipt):
    return (
        "**Bajuto Task 36 — controlled reporting receipt**\n\n"
        f"Event ID: `{receipt['event_id']}`\n\n"
        f"Stage: `{receipt['stage']}` · Evidence: `{receipt['origin']}` · "
        f"Status: `{receipt['status']}` · Exit: `{receipt['exit_code']}`\n\n"
        "Reporting only. This receipt does not grant execution approval."
    )


def private_file(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        os.close(fd)
        raise ValueError
    return fd


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_directory(path):
    try:
        path.mkdir(mode=0o700)
    except FileNotFoundError:
        make_directory(path.parent)
        make_directory(path)
    except FileExistsError:
        return
    else:
        sync_directory(path.parent)


@contextmanager
def locked_outbox(path):
    make_directory(path)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError
    with os.fdopen(private_file(path / ".lock", os.O_RDWR | os.O_CREAT), "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def save(path, state, receipt, comment_id=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(json.dumps({"state": state, "receipt": receipt, "comment_id": comment_id},
                                  sort_keys=True).encode())
            file.flush()
            os.fsync(file.fileno())
            os.replace(temp, path)
            sync_directory(path.parent)
        finally:
            if temp.exists():
                temp.unlink()


def read(path, event_id):
    with os.fdopen(private_file(path, os.O_RDONLY), "rb") as file:
        data = file.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError
    item = decode(data)
    if not isinstance(item, dict) or set(item) != {"state", "receipt", "comment_id"}:
        raise ValueError
    state, receipt, comment_id = item["state"], validate(item["receipt"]), item["comment_id"]
    if (receipt["event_id"] != event_id or state not in ("PENDING", "UNKNOWN", "SENT")
            or (state == "SENT" and (type(comment_id) is not int or comment_id < 1))
            or (state != "SENT" and comment_id is not None)):
        raise ValueError
    return state, receipt


def gh(args, payload=None):
    env = {key: value for key, value in os.environ.items()
           if key not in {"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
                          "GH_DEBUG", "GH_HOST", "GH_FORCE_TTY"}}
    env.update(GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1",
               GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
    try:
        options = {"input": payload} if payload is not None else {"stdin": subprocess.DEVNULL}
        result = subprocess.run([GH, *args], **options, shell=False, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=env, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 and len(result.stdout) <= LIMIT else None


def login(api):
    result = api(["api", "--hostname", "github.com", "user", "--jq", ".login"])
    if result is not None and re.fullmatch(rb"[A-Za-z0-9-]{1,39}\n?", result):
        return result.strip().decode()
    return None


def handle(path, receipt, api, *, reconcile):
    event_id = receipt["event_id"] if receipt is not None else path.stem
    try:
        state, previous = read(path, event_id)
    except FileNotFoundError:
        if receipt is None:
            return "EVENT_NOT_FOUND"
        save(path, "PENDING", receipt)
        state, previous = "PENDING", receipt
    if receipt is not None and previous != receipt:
        return "EVENT_CONFLICT"
    if state == "SENT":
        return "ALREADY_SENT"
    if state == "UNKNOWN" and not reconcile:
        return "UNKNOWN_RECONCILIATION_REQUIRED"
    if state == "PENDING" and reconcile:
        return "PENDING_NOT_SUBMITTED"
    account = login(api)
    if account is None:
        return state + "_AUTH_UNAVAILABLE"

    body = comment(previous)
    prefix = ["api", "--hostname", "github.com"]
    if reconcile:
        # Absent, conflicting, or incomplete matches never make another POST safe.
        selector = f'.[] | select(.body == {json.dumps(body)} and .user.login == {json.dumps(account)}) | .id'
        output = api([*prefix, "--paginate", ISSUE + "?per_page=100", "--jq", selector])
        if output is None or not re.fullmatch(rb"[1-9][0-9]{0,18}\n?", output):
            return "UNKNOWN_NO_UNIQUE_CONFIRMATION"
        comment_id = int(output)
    else:
        # Persist uncertainty before a request with side effects, including process interruption.
        save(path, "UNKNOWN", previous)
        output = api([*prefix, "--method", "POST", ISSUE, "--input", "-",
                      "--jq", "{id,body,user:{login:.user.login}}"],
                     json.dumps({"body": body}).encode())
        try:
            reply = decode(output) if output is not None else {}
            comment_id = reply["id"]
            if (type(comment_id) is not int or not 0 < comment_id <= 10**19 - 1
                    or reply["body"] != body or reply["user"]["login"] != account):
                raise ValueError
        except (KeyError, TypeError, ValueError, RecursionError):
            return "UNKNOWN_RECONCILIATION_REQUIRED"
    save(path, "SENT", previous, comment_id)
    return "RECONCILED_SENT" if reconcile else "SENT"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("publish", "reconcile"))
    parser.add_argument("event_id", nargs="?")
    args = parser.parse_args()
    if os.geteuid() == 0:
        print("TASK36_REPORT=NONROOT_REQUIRED")
        return 1
    os.umask(0o077)
    try:
        receipt = None
        if args.action == "publish" and args.event_id is None:
            data = sys.stdin.buffer.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError
            receipt = validate(decode(data))
            event_id = receipt["event_id"]
        elif args.action == "reconcile" and args.event_id and EVENT.fullmatch(args.event_id):
            event_id = args.event_id
        else:
            raise ValueError
        with locked_outbox(OUTBOX):
            result = handle(OUTBOX / (event_id + ".json"), receipt, gh,
                            reconcile=args.action == "reconcile")
    except (OSError, ValueError, RecursionError, KeyboardInterrupt):
        result = "LOCAL_INPUT_OR_OUTBOX_UNAVAILABLE"
    print("TASK36_REPORT=" + result)
    return 0 if result in ("SENT", "ALREADY_SENT", "RECONCILED_SENT") else 1


if __name__ == "__main__":
    sys.exit(main())
