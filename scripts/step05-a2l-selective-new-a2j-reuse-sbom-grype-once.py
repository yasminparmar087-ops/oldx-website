#!/usr/bin/env python3
"""Step05 A2L: reuse saved Mediator SBOM; Grype Mediator + Syft/Grype three others. DEFAULT OFF.
Source-only until distinct owner approval. No build, pull, push, image/run/stop,
network/cloud/IAM/Firebase/production operation. All evidence kept under /root.
"""
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path("/root")
SOURCE = "ce36252695a94b06322d087255a8709d953f59b5"
JOURNAL = ROOT / ".oldx-step05-a2j-retained-publication-once-20261202"
OLD_A2K_MARK = ROOT / ".oldx-step05-a2k-new-four-digest-scans-once-20261202"
OLD_A2K_OUT = ROOT / "oldx-step05-a2k-new-four-digest-scan-evidence-20261202"
MEDIATOR_SBOM_SHA = "56c52cbf1a36cca58b59d41eb04cf58b35b0d7758b3b8d8ce3d464f2e6bf0c4d"
MARK = ROOT / ".oldx-step05-a2l-selective-new-a2j-scan-once-20261202"
OUT = ROOT / "oldx-step05-a2l-selective-new-a2j-scan-evidence-20261202"
APPROVE = "--owner-approve-selective-a2l-reuse-mediator-sbom-once"
SYFT = ROOT / "oldx-tools/a2j-scanner-tools/syft"
GRYPE = ROOT / "oldx-tools/grype-v0.122.1/grype"
DOCKER = Path("/usr/bin/docker")
TOOLS = {
    SYFT: "de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe",
    GRYPE: "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b",
}
CHILDREN = {
    "mediator": "sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0",
    "gateway": "sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478",
    "backend": "sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea",
    "reader": "sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e",
}
H64 = re.compile(r"sha256:[a-f0-9]{64}\Z")

class Stop(Exception):
    pass

def need(ok, reason):
    if not ok:
        raise Stop(reason)

def owned(path, *, executable=False, mode=None):
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid == 0
         and not s.st_mode & 0o022, "FILE_OWNER_OR_MODE_UNTRUSTED")
    if mode is not None:
        need(stat.S_IMODE(s.st_mode) == mode, "FILE_PRIVATE_MODE_DRIFT")
    if executable:
        need(s.st_mode & stat.S_IXUSR, "EXECUTABLE_NOT_MARKED")
    return s

def safe_journal():
    need(not os.path.lexists(MARK), "A2L_ATTEMPT_ALREADY_CONSUMED")
    owned(JOURNAL, mode=0o600)
    raw = JOURNAL.read_bytes()
    need(0 < len(raw) <= 30000, "PUBLICATION_JOURNAL_SIZE")
    rows = [json.loads(x) for x in raw.splitlines() if x.strip()]
    need(len(rows) == 10, "PUBLICATION_RECORD_COUNT")
    first, last = rows[0], rows[-1]
    need(first.get("outcome") == "CONSUMED"
         and first.get("sourceRevision") == SOURCE
         and re.fullmatch(r"a2j-ce36252695a9-[0-9a-f]{24}", first.get("tag",""))
         and last.get("outcome") == "FOUR_PUBLISHED_SECURITY_HOLD"
         and last.get("digests") == CHILDREN,
         "PUBLICATION_SUCCESS_PROVENANCE_DRIFT")
    result = {}
    for i, (role, digest) in enumerate(CHILDREN.items()):
        before, after = rows[1 + 2*i:3 + 2*i]
        local = after.get("localImageId", "")
        need(before.get("role") == role and before.get("outcome") == "ABOUT_TO_PUSH"
             and before.get("ref","").endswith(":" + first["tag"])
             and after.get("role") == role
             and after.get("outcome") == "DIGEST_AND_CONFIG_BOUND"
             and after.get("image","").endswith("@" + digest)
             and H64.fullmatch(local)
             and H64.fullmatch(after.get("configDigest",""))
             and re.fullmatch(r"[a-f0-9]{64}", after.get("sourceProvenanceSha256","")),
             "ROLE_CHILD_LOCAL_BINDING_DRIFT")
        result[role] = {"imageId":local, "localTag":before["ref"], "child":digest,
                        "configDigest":after["configDigest"],
                        "provenance":after["sourceProvenanceSha256"]}
    need(len({x["imageId"] for x in result.values()}) == 4,
         "DUPLICATE_LOCAL_IMAGE_ID")
    return result

def preflight():
    need(os.geteuid() == 0 and "microsoft" in platform.release().lower()
         and os.environ.get("WSL_DISTRO_NAME") == "OLDX-Ubuntu-24.04",
         "ROOT_OWNER_WSL_REQUIRED")
    need(not os.path.lexists(OUT), "PREVIOUS_A2L_EVIDENCE_EXISTS")
    result = safe_journal()
    verify_saved_mediator(result["mediator"])
    for binary, digest in TOOLS.items():
        owned(binary, executable=True)
        need(hashlib.sha256(binary.read_bytes()).hexdigest() == digest,
             "SCANNER_BINARY_HASH_CHANGED")
    owned(DOCKER, executable=True)
    with DOCKER.open("rb") as stream:
        need(stream.read(4) == b"\x7fELF", "DOCKER_NOT_LINUX_ELF")
    need(os.stat(ROOT).st_uid == 0, "ROOT_OWNER_MISMATCH")
    import shutil
    need(shutil.disk_usage(ROOT).free >= 2 * 1024**3, "FREE_ROOT_DISK_LOW")
    return result

def call(argv, env, timeout, outfile=None):
    try:
        if outfile is None:
            p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=timeout, check=False)
            need(p.returncode == 0, "SUBPROCESS_NONZERO_" + Path(str(argv[0])).name)
            need(len(p.stdout) <= 10 * 1024**2, "COMMAND_OUTPUT_TOO_LARGE")
            return p.stdout
        with outfile.open("xb") as out:
            p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                               stdout=out, stderr=subprocess.PIPE,
                               timeout=timeout, check=False)
        if p.returncode != 0:
            # Retain private, bounded first-error evidence; never print raw scanner stderr.
            with (outfile.parent / (outfile.name + ".stderr")).open("xb") as err:
                err.write(p.stderr[:65536])
                err.flush()
                os.fsync(err.fileno())
            raise Stop("SCAN_NONZERO_" + Path(str(argv[0])).name
                       + "_EXIT_" + str(p.returncode))
        need(outfile.stat().st_size > 0 and outfile.stat().st_size < 200 * 1024**2,
             "SCAN_OUTPUT_SIZE_INVALID")
        return b""
    except subprocess.TimeoutExpired:
        raise Stop("SCAN_TIMEOUT_UNKNOWN_NO_RETRY") from None
    except OSError:
        raise Stop("BINARY_OR_EVIDENCE_IO_FAILED") from None

def image_check(role, record, env):
    raw = call([str(DOCKER), "--host=unix:///var/run/docker.sock",
                "image", "inspect", record["imageId"]], env, 40)
    images = json.loads(raw)
    need(isinstance(images, list) and len(images) == 1, "EXACT_IMAGE_REQUIRED")
    tagged = json.loads(call([str(DOCKER), "--host=unix:///var/run/docker.sock",
        "image", "inspect", record["localTag"]], env, 40))
    need(isinstance(tagged, list) and len(tagged) == 1
         and tagged[0].get("Id") == record["imageId"], "LOCAL_PUBLISHED_TAG_ID_DRIFT")
    image = images[0]
    config = image.get("Config") or {}
    labels = config.get("Labels") or {}
    need(image.get("Id") == record["imageId"]
         and image.get("Os") == "linux"
         and image.get("Architecture") == "amd64"
         and config.get("User") == "65532:65532"
         and config.get("Entrypoint") == ["/nodejs/bin/node"]
         and config.get("Cmd") == [f"functions/staging-marketplace/four-role/{role}.mjs"]
         and config.get("WorkingDir") == "/app"
         and "OLDX_H2AH_ENABLED=false" in (config.get("Env") or [])
         and "OLDX_H2AH_ENABLED=true" not in (config.get("Env") or [])
         and labels.get("oldx.repair.role") == role
         and labels.get("oldx.a2c.source") == SOURCE,
         "LOCAL_IMAGE_NOT_APPROVED_A2J_OFF")
    return True

def write_journal(log, row):
    log.write(json.dumps(row, sort_keys=True) + "\n")
    log.flush()
    os.fsync(log.fileno())

def parse_sbom(path, record):
    obj = json.loads(path.read_bytes())
    arts = obj.get("artifacts")
    need(isinstance(arts, list) and len(arts) > 0, "SYFT_PACKAGES_NOT_FOUND")
    source = obj.get("source") or {}
    need(source.get("type") == "image", "SYFT_SOURCE_TYPE_NOT_IMAGE")
    meta = source.get("metadata") or {}
    need(isinstance(meta, dict), "SYFT_NATIVE_METADATA_MISSING")
    user = meta.get("userInput") or ""
    tags = meta.get("tags") or []
    tag_matches = (isinstance(user, str) and record["localTag"] in user) or (
        isinstance(tags, list) and record["localTag"] in tags)
    need(tag_matches, "SYFT_METADATA_LOCAL_TAG_MISMATCH")
    need(meta.get("imageID") in (record["imageId"], record["configDigest"]),
         "SYFT_METADATA_LOCAL_IMAGE_ID_MISMATCH")
    return len(arts)


def verify_saved_mediator(record):
    owned(OLD_A2K_MARK, mode=0o600)
    old_rows = [json.loads(x) for x in OLD_A2K_MARK.read_text().splitlines()
                if x.strip()]
    need(len(old_rows) == 2 and old_rows[0].get("state") == "CONSUMED"
         and old_rows[0].get("sourceRevision") == SOURCE
         and old_rows[1].get("phase") == "START"
         and old_rows[1].get("role") == "mediator"
         and old_rows[1].get("childDigest") == record["child"]
         and old_rows[1].get("imageId") == record["imageId"],
         "OLD_A2K_PARTIAL_MARKER_UNEXPECTED")
    st = OLD_A2K_OUT.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0
         and stat.S_IMODE(st.st_mode) == 0o700,
         "OLD_A2K_PRIVATE_DIRECTORY_UNTRUSTED")
    saved = OLD_A2K_OUT / "mediator.syft.json"
    owned(saved, mode=0o600)
    need(0 < saved.stat().st_size <= 100 * 1024**2,
         "SAVED_MEDIATOR_SBOM_SIZE")
    need(hashlib.sha256(saved.read_bytes()).hexdigest() == MEDIATOR_SBOM_SHA,
         "SAVED_MEDIATOR_SBOM_SHA_DRIFT")
    need(parse_sbom(saved, record) == 86,
         "SAVED_MEDIATOR_SBOM_PACKAGE_OR_ID_DRIFT")
    need(not os.path.lexists(OLD_A2K_OUT / "mediator.grype.json"),
         "OLD_A2K_MEDIATOR_GRYPE_UNEXPECTED")
    for role in ("gateway", "backend", "reader"):
        for kind in ("syft", "grype"):
            need(not os.path.lexists(OLD_A2K_OUT / (role + "." + kind + ".json")),
                 "OLD_A2K_OTHER_SCAN_ALREADY_EXISTS")
    return saved

def parse_grype(path):
    obj = json.loads(path.read_bytes())
    matches = obj.get("matches")
    db = (obj.get("descriptor") or {}).get("db")
    need(isinstance(matches, list) and isinstance(db, dict) and db,
         "GRYPE_REPORT_DB_OR_MATCHES_INCOMPLETE")
    severity = Counter(str((m.get("vulnerability") or {}).get("severity","Unknown"))
                       for m in matches if isinstance(m, dict))
    return len(matches), dict(severity), {
        k: db.get(k) for k in ("schemaVersion", "built", "checksum")
        if k in db}

def main(argv):
    if argv != [APPROVE]:
        print("DEFAULT_OFF_EXPLICIT_A2L_OWNER_APPROVAL_REQUIRED")
        return 2
    os.umask(0o077)
    try:
        rows = preflight()
        env = {"HOME":str(ROOT), "PATH":"/usr/bin:/bin",
               "DOCKER_HOST":"unix:///var/run/docker.sock",
               "SYFT_CHECK_FOR_APP_UPDATE":"false",
               "SYFT_SOURCE_IMAGE_DEFAULT_PULL_SOURCE":"docker",
               "GRYPE_CHECK_FOR_APP_UPDATE":"false",
               "GRYPE_DB_AUTO_UPDATE":"false"}
        # Inspect all four exact local images BEFORE consuming the scan marker.
        for role, record in rows.items():
            image_check(role, record, env)
        # Mark immediately before first new Grype / remaining Syft; never overwrite/retry.
        fd = os.open(MARK, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        OUT.mkdir(mode=0o700)
        with os.fdopen(fd,"w") as journal:
            write_journal(journal, {"state":"CONSUMED","sourceRevision":SOURCE,
                 "scope":"CURRENT_A2J_SELECTIVE_REUSE_MEDIATOR_SBOM_ONLY"})
            for role, rec in rows.items():
                write_journal(journal, {"role":role,"phase":"START",
                     "childDigest":rec["child"],"imageId":rec["imageId"]})
                grype = OUT / (role + ".grype.json")
                image_check(role, rec, env)
                if role == "mediator":
                    sbom = verify_saved_mediator(rec)
                    pkgs = 86
                    write_journal(journal, {"role":role,"phase":"SAVED_SBOM_VERIFIED_REUSED",
                         "packages":pkgs,"sha256":MEDIATOR_SBOM_SHA})
                else:
                    sbom = OUT / (role + ".syft.json")
                    call([str(SYFT),"scan","docker:"+rec["localTag"],
                         "--scope","squashed","-o","syft-json"],env,600,sbom)
                    pkgs=parse_sbom(sbom,rec)
                    write_journal(journal, {"role":role,"phase":"NEW_SBOM_COMPLETE",
                         "packages":pkgs,"sha256":hashlib.sha256(sbom.read_bytes()).hexdigest()})
                call([str(GRYPE),"sbom:"+str(sbom),"-o","json"],env,600,grype)
                matches, severity, db = parse_grype(grype)
                write_journal(journal, {"role":role,"phase":"GRYPE_COMPLETE",
                     "matches":matches,"severity":severity,"db":db,
                     "sha256":hashlib.sha256(grype.read_bytes()).hexdigest()})
                print(f"A2L_NEW_A2J_SCAN_COMPLETE={role} PACKAGES={pkgs} "
                      f"MATCHES={matches} HIGH={severity.get('High',0)} "
                      f"CRITICAL={severity.get('Critical',0)}",flush=True)
            write_journal(journal, {"state":"SELECTIVE_FOUR_GRYPE_THREE_NEW_SBOM_COMPLETED_SECURITY_HOLD"})
        print("A2L_RESULT=REUSED_MEDIATOR_SBOM_FOUR_GRYPE_THREE_NEW_SYFT_COMPLETE_SECURITY_HOLD")
        print("CLOUD_ACTIONS=NONE PRODUCTION=OFF")
        return 0
    except (Stop, OSError, ValueError, KeyError, TypeError, AttributeError) as ex:
        reason = str(ex) if isinstance(ex, Stop) else type(ex).__name__
        print("STOP_A2L_NO_AUTOMATIC_RETRY",reason)
        print("PRESERVE_ALL_PRIVATE_JOURNALS_AND_REPORTS")
        return 2

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
