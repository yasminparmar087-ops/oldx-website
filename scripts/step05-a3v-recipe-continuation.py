#!/usr/bin/env python3
"""Verify the retained hosted-worker serialization before A3V custody and scans."""

from datetime import datetime
import os
from pathlib import Path
import re
import runpy
import stat
import sys

SIGNED = runpy.run_path(str(Path(__file__).with_name("step05-a3v-signed-continuation.py")))
POST = SIGNED["POST_BUILD"]
PRIOR_SIGNED = SIGNED["STATE"]
STATE = PRIOR_SIGNED.with_name("oldx-a3v-recipe-continuation-20261205")
EVENT = "6537ec91-da6e-464d-a7b3-7c2cd001c380"
CHILD, JOB = SIGNED["CHILD"], SIGNED["JOB"]
need = POST["need"]
STEP_METADATA = {"timing", "pullTiming", "status"}
POOL_FIELDS = {"name", "workerRelease", "resolvedWorkerRelease"}
RFC3339_UTC = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")
SCAN_FILES = ("signed-provenance-verified.json", "phase-IMAGE_CUSTODY.json", "phase-SYFT_SBOM.json",
              "phase-GRYPE_SCAN.json", "gateway.syft.json", "gateway.grype.json", "scan-summary.json")


def utc_timestamp(value):
    match = RFC3339_UTC.fullmatch(value)
    if match is None:
        raise ValueError("Unsupported timestamp")
    return datetime.fromisoformat(match[1]), (match[2] or "").ljust(9, "0")


def time_span(value):
    if set(value) != {"startTime", "endTime"}:
        raise ValueError("Unsupported step timing")
    start, end = (utc_timestamp(value[field]) for field in ("startTime", "endTime"))
    if start > end:
        raise ValueError("Reversed step timing")
    return start, end


def steps_match(signed, recipe):
    steps = signed["steps"]
    return isinstance(steps, list) and len(steps) == len(recipe["steps"]) == 2 and all(
        {key: value for key, value in actual.items() if key not in STEP_METADATA} == expected
        for actual, expected in zip(steps, recipe["steps"], strict=True))


def step_metadata_matches(signed, terminal):
    steps, reported = signed["steps"], terminal["steps"]
    if not isinstance(steps, list) or len(steps) != len(reported) or len(steps) != 2:
        return False
    for step, result in zip(steps, reported, strict=True):
        if step.get("status", "SUCCESS") != "SUCCESS" or result.get("status") != "SUCCESS":
            return False
        for field in ("timing", "pullTiming"):
            if field in step and time_span(step[field]) != time_span(result[field]):
                return False
    return True


def default_pool(options):
    pool = options.get("pool")
    # ProtoJSON null, an empty object and an empty name all leave the private-pool selector unset.
    return (options.get("workerPool", "") == ""
            and (pool is None or (isinstance(pool, dict) and not (pool.keys() - POOL_FIELDS)
                                  and pool.get("name", "") == "")))


def hosted_release(signed, terminal):
    # The exact held job predates Google's March 2027 migration from the legacy default.
    created, _ = utc_timestamp(terminal["createTime"])
    if created.date().isoformat() != "2026-12-04":
        return False
    terminal_options = terminal["options"]
    if "resolvedWorkerRelease" in signed:
        return False
    for options in (signed, terminal_options):
        pool = options.get("pool") or {}
        if (not isinstance(pool, dict) or options.get("workerRelease", "") not in ("", "legacy")
                or options.get("resolvedWorkerRelease", "") not in ("", "legacy")
                or pool.get("workerRelease", "") not in ("", "legacy")
                or pool.get("resolvedWorkerRelease", "") not in ("", "legacy")):
            return False
    return True


def matching_source_provenance(signed, terminal, source):
    for record in (signed["sourceProvenance"], terminal["sourceProvenance"]):
        if (not isinstance(record, dict) or record.keys() - {"resolvedGitSource", "fileHashes"}
                or record.get("resolvedGitSource") != source):
            return False
    signed_hashes = signed["sourceProvenance"].get("fileHashes", {})
    return (isinstance(signed_hashes, dict)
            and signed_hashes == terminal["sourceProvenance"].get("fileHashes", {}))


def dependency_checks(definition, external, recipe):
    approved = recipe["source"]["gitSource"]
    git_uris = ("git+" + approved["url"], "git+" + approved["url"] + ".git")
    expected_workers = []
    for step in recipe["steps"]:
        image = step["name"]
        digest = image.rsplit("@sha256:", 1)[1]
        expected_workers.append(((image, image + "@sha256:" + digest), {"sha256": digest}))

    def deps():
        value = definition()["resolvedDependencies"]
        if not isinstance(value, list):
            raise ValueError("Unsupported dependencies")
        return value

    def git():
        items = [entry for entry in deps() if entry.get("uri") in git_uris]
        explicit = external().get("sourceToBuild")
        revision = approved["revision"]
        return (len(items) == 1 and items[0]["digest"] in ({"sha1": revision}, {"gitCommit": revision})
                and (explicit is None
                     or (set(explicit) <= {"repository", "ref", "dir"}
                         and explicit["repository"] in git_uris and explicit["ref"] == revision
                         and explicit.get("dir", "") == "")))

    def workers():
        entries = deps()
        return len(entries) == 3 and all(
            len([entry for entry in entries if entry.get("uri") in names]) == 1
            and any(entry.get("uri") in names and entry.get("digest") == digest for entry in entries)
            for names, digest in expected_workers)

    return (("GIT", git), ("IMAGES", workers))


def serialization_checks(definition, external, recipe, policy, terminal):
    def config():
        return policy["decode"](policy["decode_base64"](external()["buildConfig"]))

    # Decode once. A missing, malformed or unexpected object fails through the fixed checks.
    try:
        signed = config()
    except (KeyError, TypeError, ValueError, RecursionError, policy["Stop"]):
        signed = None
    optional = ("source", "images", "serviceAccount", "timeout", "queueTtl", "tags")
    return (
        ("CONFIG", lambda: not (signed.keys() - recipe.keys() - {"substitutions", "sourceProvenance"})
         and not signed.get("substitutions")
         and all(signed[field] == recipe[field] for field in optional if field in signed)),
        ("STEPS", lambda: steps_match(signed, recipe)),
        ("TIMES", lambda: step_metadata_matches(signed, terminal)),
        ("OPTIONS", lambda: {key: value for key, value in signed["options"].items()
                             if key not in {"pool", "workerRelease"}} == recipe["options"]
         and {key: value for key, value in terminal["options"].items()
              if key not in {"pool", "workerPool", "workerRelease", "resolvedWorkerRelease"}} == recipe["options"]),
        ("POOL", lambda: default_pool(signed["options"]) and default_pool(terminal["options"])),
        ("RELEASE", lambda: hosted_release(signed["options"], terminal)),
        ("RESOLVED", lambda: matching_source_provenance(signed, terminal, recipe["source"]["gitSource"])),
        *dependency_checks(definition, external, recipe),
    )


def check_previous(path, read, manifest, bundle):
    need(path.is_dir() and not path.is_symlink() and POST["protected"](path)
         and stat.S_IMODE(path.stat().st_mode) == 0o700, "SIGNED_HOLD_DIRECTORY_UNVERIFIED")
    decode = POST["decode"]
    receipt = decode(read(path / "sanitized-report.json", 2048, private=True))
    need(receipt == {"schema": "oldx.task36.report.v1", "event_id": EVENT, "stage": "A3V_POST_BUILD",
                     "origin": "ACTUAL_LOCAL", "status": "HOLD", "exit_code": 1, "phase": "SIGNED_PROVENANCE",
                     "reason": "SIGNED_CHECKS_FAILED_RECIPE_SOURCE"}, "SIGNED_HOLD_RECEIPT_UNVERIFIED")
    phase = decode(read(path / "phase-SIGNED_PROVENANCE.json", 2048, private=True))
    need(phase == {"phase": "SIGNED_PROVENANCE", "digest": CHILD, "event": EVENT},
         "SIGNED_HOLD_PHASE_UNVERIFIED")
    checks = decode(read(path / "retained-signed-checks.json", 2048, private=True))
    need(checks == {
        "checks": {"SCHEMA": True, "SUBJECT": True, "BUILDER": True, "JOB": True, "MODE": True,
                   "RECIPE": False, "SOURCE": False},
        "digest": CHILD, "job": JOB, "manifestSha256": POST["digest"](manifest),
        "envelopeSha256": POST["digest"](bundle),
    }, "SIGNED_HOLD_FILE_HASH_OR_CHECKS_UNVERIFIED")
    need(not any(os.path.lexists(path / name) for name in SCAN_FILES), "SIGNED_HOLD_CUSTODY_OR_SCAN_STARTED")


def continue_verification(work, phase):
    os.environ["HOME"] = str(POST["HOME"])
    os.chdir("/")
    policy = POST["load_policy"]()
    key = POST["pinned"](POST["KEY"], POST["KEY_SHA"])
    recipe = policy["decode"](POST["pinned"](POST["RECIPE"], POST["RECIPE_SHA"]))
    expected_tag = POST["IMAGE"] + ":" + POST["TAG"]
    need(recipe["images"] == [expected_tag] and SIGNED["HTTPS_SUBJECT"] == "https://" + expected_tag
         and policy["HEX"].fullmatch(CHILD.removeprefix("sha256:")) and policy["UUID"].fullmatch(JOB)
         and not recipe["options"].keys() & {"pool", "workerPool", "workerRelease", "resolvedWorkerRelease"},
         "RECIPE_CONTINUATION_SCOPE_UNVERIFIED")
    read = policy["bounded_read"]
    terminal = POST["verify_journal"](POST["JOURNAL"], recipe, read)
    manifest, descriptor, bundle = SIGNED["retained_evidence"](SIGNED["PRIOR"], read)
    check_previous(PRIOR_SIGNED, read, manifest, bundle)

    phase("SIGNED_PROVENANCE")
    statement = policy["authenticated_statement"](policy["decode"](bundle), key)
    checks = SIGNED["signed_checks"](
        statement, recipe, policy,
        serialization=lambda definition, external: serialization_checks(definition, external, recipe, policy, terminal),
    )
    hashes = {"digest": CHILD, "job": JOB, "manifestSha256": POST["digest"](manifest),
              "envelopeSha256": POST["digest"](bundle)}
    POST["evidence"](work, "retained-recipe-checks", {"checks": checks, **hashes})
    failed = [label for label, success in checks.items() if not success]
    reason = "SIGNED_CHECKS_FAILED_" + "_".join(failed)
    if len(reason) > 80:
        # All labels remain available on the console and in the local check receipt.
        reason = "SIGNED_FAILED_" + "_".join(label[:3] for label in failed)
    if failed:
        print("A3V_SIGNED_FAILED_CHECKS=" + ",".join(failed), flush=True)
    need(not failed, reason)
    POST["evidence"](work, "signed-provenance-verified", hashes)
    print("A3V_SIGNED_PROVENANCE=VERIFIED", flush=True)

    _, _, env, token = POST["owner_tools"](phase)
    return POST["verify_custody_and_scan"](work, phase, policy, recipe, manifest, descriptor, env, token)


if __name__ == "__main__":
    sys.exit(POST["main"](state=STATE, verify=continue_verification))
