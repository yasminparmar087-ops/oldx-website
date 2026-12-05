#!/usr/bin/env python3
"""Continue the exact A3V digest from retained, authenticated owner evidence."""

import os
from pathlib import Path
import runpy
import stat
import sys

POST_BUILD = runpy.run_path(str(Path(__file__).with_name("step05-a3v-post-build.py")))
PRIOR = POST_BUILD["STATE"]
STATE = PRIOR.with_name("oldx-a3v-signed-continuation-20261205")
EVENT = "cd043f63-be5e-4a35-b682-016250296b62"
HTTPS_SUBJECT = ("https://asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/"
                 "oldx-c2-gateway-h2ah:a3v-b116858-frontend-recovery-once")
CHILD = POST_BUILD["CHILD"]
JOB = POST_BUILD["JOB"]
EVIDENCE_LIMIT = 64 * 1024 * 1024
need = POST_BUILD["need"]


def signed_checks(statement, recipe, policy, *, serialization=None):
    """Return all fixed check outcomes over the authenticated, unmodified DSSE payload."""
    child = CHILD.removeprefix("sha256:")
    tag, = recipe["images"]
    repo = tag.rsplit(":", 1)[0]
    source = recipe["source"]["gitSource"]
    uris = ("git+" + source["url"], "git+" + source["url"] + ".git")
    checks = {}

    def check(label, assertion):
        try:
            checks[label] = bool(assertion())
        except (KeyError, AttributeError, TypeError, ValueError, IndexError, RecursionError, policy["Stop"]):
            checks[label] = False

    def definition():
        return statement["predicate"]["buildDefinition"]

    def details():
        return statement["predicate"]["runDetails"]

    def external():
        return definition()["externalParameters"]

    def schema():
        return (statement["_type"] in ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
                and statement["predicateType"] == policy["PREDICATE"])

    def subject():
        subjects = statement["subject"]
        return (isinstance(subjects, list) and len(subjects) == 1
                and subjects[0]["name"] in (tag, repo, repo + "@sha256:" + child, HTTPS_SUBJECT)
                and subjects[0]["digest"] == {"sha256": child})

    def invocation():
        return details()["metadata"]["invocationId"] in tuple(
            f"https://cloudbuild.googleapis.com/v1/projects/{project}/locations/asia-south1/builds/{JOB}"
            for project in ("oldx-staging", "38472235077"))

    def mode():
        params = external()
        return ("buildConfigSource" not in params and not params.get("substitutions")
                and not definition().get("internalParameters", {}).get("triggerUri"))

    def config():
        signed = policy["decode"](policy["decode_base64"](external()["buildConfig"]))
        optional = ("source", "images", "serviceAccount", "timeout", "queueTtl", "tags")
        return (not (signed.keys() - recipe.keys() - {"substitutions"})
                and signed["steps"] == recipe["steps"] and signed["options"] == recipe["options"]
                and not signed.get("substitutions")
                and all(signed[field] == recipe[field] for field in optional if field in signed))

    def git_source():
        dependencies = [entry for entry in definition()["resolvedDependencies"] if entry.get("uri") in uris]
        explicit = external().get("sourceToBuild", {})
        return (len(dependencies) == 1 and dependencies[0]["digest"] == {"sha1": source["revision"]}
                and ("sourceToBuild" not in external()
                     or (explicit["repository"] in uris and explicit["ref"] == source["revision"]
                         and explicit.get("dir", "") == "")))

    check("SCHEMA", schema)
    check("SUBJECT", subject)
    check("BUILDER", lambda: details()["builder"]["id"] == policy["BUILDER"]
          and definition()["buildType"] == policy["BUILD_TYPE"])
    check("JOB", invocation)
    check("MODE", mode)
    if serialization is None:
        check("RECIPE", config)
        check("SOURCE", git_source)
    else:
        for label, assertion in serialization(definition, external):
            check(label, assertion)
    return checks


def retained_evidence(path, read):
    need(path.is_dir() and not path.is_symlink() and POST_BUILD["protected"](path)
         and stat.S_IMODE(path.stat().st_mode) == 0o700, "PRIOR_EVIDENCE_DIRECTORY_UNVERIFIED")
    decode = POST_BUILD["decode"]
    receipt = decode(read(path / "sanitized-report.json", 2048, private=True))
    need(receipt == {"schema": "oldx.task36.report.v1", "event_id": EVENT, "stage": "A3V_POST_BUILD",
                     "origin": "ACTUAL_LOCAL", "status": "HOLD", "exit_code": 1,
                     "phase": "SIGNED_PROVENANCE", "reason": "SIGNED_CHILD_SUBJECT_MISMATCH"},
         "PRIOR_SUBJECT_HOLD_UNVERIFIED")
    for phase in ("REGISTRY_MANIFEST", "SIGNED_PROVENANCE"):
        saved = decode(read(path / ("phase-" + phase + ".json"), 2048, private=True))
        need(saved == {"phase": phase, "digest": CHILD, "event": EVENT}, "PRIOR_PHASE_RECEIPT_UNVERIFIED")
    for name in ("signed-provenance-verified.json", "phase-IMAGE_CUSTODY.json", "phase-SYFT_SBOM.json",
                 "phase-GRYPE_SCAN.json", "gateway.syft.json", "gateway.grype.json", "scan-summary.json"):
        need(not os.path.lexists(path / name), "PRIOR_VERIFICATION_OR_SCAN_EVIDENCE_PRESENT")
    manifest = read(path / "manifest.json", POST_BUILD["SMALL"], private=True)
    descriptor = POST_BUILD["manifest_descriptor"](manifest)
    bundle = read(path / "provenance.json", EVIDENCE_LIMIT, private=True)
    return manifest, descriptor, bundle


def continue_verification(work, phase):
    os.environ["HOME"] = str(POST_BUILD["HOME"])
    os.chdir("/")
    policy = POST_BUILD["load_policy"]()
    pinned = POST_BUILD["pinned"]
    key = pinned(POST_BUILD["KEY"], POST_BUILD["KEY_SHA"])
    recipe = policy["decode"](pinned(POST_BUILD["RECIPE"], POST_BUILD["RECIPE_SHA"]))
    expected_tag = POST_BUILD["IMAGE"] + ":" + POST_BUILD["TAG"]
    need(recipe["images"] == [expected_tag] and HTTPS_SUBJECT == "https://" + expected_tag
         and policy["HEX"].fullmatch(CHILD.removeprefix("sha256:")) and policy["UUID"].fullmatch(JOB),
         "SIGNED_CONTINUATION_SCOPE_UNVERIFIED")
    POST_BUILD["verify_journal"](POST_BUILD["JOURNAL"], recipe, policy["bounded_read"])
    manifest, descriptor, bundle = retained_evidence(PRIOR, policy["bounded_read"])

    phase("SIGNED_PROVENANCE")
    statement = policy["authenticated_statement"](policy["decode"](bundle), key)
    checks = signed_checks(statement, recipe, policy)
    evidence = POST_BUILD["evidence"]
    evidence(work, "retained-signed-checks", {
        "checks": checks, "digest": CHILD, "job": JOB,
        "manifestSha256": POST_BUILD["digest"](manifest), "envelopeSha256": POST_BUILD["digest"](bundle),
    })
    failed = [label for label, success in checks.items() if not success]
    need(not failed, "SIGNED_CHECKS_FAILED_" + "_".join(failed))
    evidence(work, "signed-provenance-verified", {
        "digest": CHILD, "job": JOB, "envelopeSha256": POST_BUILD["digest"](bundle),
    })
    print("A3V_SIGNED_PROVENANCE=VERIFIED", flush=True)

    _, _, env, token = POST_BUILD["owner_tools"](phase)
    return POST_BUILD["verify_custody_and_scan"](work, phase, policy, recipe, manifest, descriptor, env, token)


if __name__ == "__main__":
    sys.exit(POST_BUILD["main"](state=STATE, verify=continue_verification))
