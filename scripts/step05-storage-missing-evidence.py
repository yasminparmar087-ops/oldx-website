#!/usr/bin/env python3
"""Join the existing owner-private evidence index and optionally capture approved gaps."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

CUTOFF = datetime.fromisoformat("2026-12-14T06:22:59+00:00")
PUBLISHER_SUMMARY = "760a89fbb214d321dbc833740341dbe31cc8873813ad7c5d0de15410e319c259"
PUBLISHER_ROLE = "1cd87af385f5be8d8da3e87cafd642701dc729923223350060590e4b37ca2006"
PUBLISHER_POLICY = "c6bc1f4315e66396fab83c1908f342f5dec34847e44f43e272d5a12be30295b0"
ROOT_NAME = "bajuto-step05-admission-7527923608-5vio7dul"
BUCKETS = {"activation": "oldx-staging-step05-v2-38472235077",
           "fixture": "oldx-staging-step05-fixtures-38472235077"}
OPTIONS = {"options": {"requestedPolicyVersion": 3}}
REFERENCES = {"ancestry", "projectPolicy", "ancestorPolicies", "groupMemberships", "managedFolderPolicies",
              "activationPolicy", "activationMetadata", "activationFolders",
              "fixturePolicy", "fixtureMetadata", "fixtureFolders", "iamWriter", "configVersionWriter",
              "trustVersionWriter", "signingCustody", "releaseContract", "runtimeBaselines",
              "effectiveStorageIsolation", "fixtureReceipt", "configPayload", "trustPayload"}
CALLS = {"projectPolicy": ("https://cloudresourcemanager.googleapis.com/v3/projects/oldx-staging:getIamPolicy", OPTIONS)}
for name, bucket in BUCKETS.items():
    prefix = f"https://storage.googleapis.com/storage/v1/b/{bucket}"
    CALLS[name + "Policy"] = (prefix + "/iam?optionsRequestedPolicyVersion=3", None)
    CALLS[name + "Metadata"] = (prefix + "?" + urlencode(
        {"fields": "name,projectNumber,metageneration,iamConfiguration"}), None)
    CALLS[name + "Folders"] = (prefix + "/managedFolders?maxResults=100", None)


def need(condition, label):
    if not condition:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, pin=None):
    need(path.is_absolute(), "ABSOLUTE_PRIVATE_PATH_REQUIRED")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077
             and 0 < info.st_size <= 4 * 1024 * 1024, "PRIVATE_FILE_INVALID")
        raw = stream.read(info.st_size + 1)
        need(len(raw) == info.st_size and (pin is None or sha(raw) == pin), "PRIVATE_HASH_MISMATCH")
    return raw


def document(path, pin=None):
    return json.loads(read(path, pin))


def encode(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def provider_read_batch(review, approval, chosen, storage):
    need(approval.isdecimal() and int(approval) > 7648843045, "EXACT_STORAGE_READ_APPROVAL_REQUIRED")
    need(bool(chosen) and chosen <= CALLS.keys(), "UNKNOWN_OR_EMPTY_READ_SCOPE")
    need(datetime.now(timezone.utc) < CUTOFF, "READ_WINDOW_EXPIRED")
    target = review / ("storage-missing-reads-" + approval)
    need(not os.path.lexists(target), "READ_BATCH_ALREADY_CLAIMED")
    sdk = "/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
    env = {"HOME": "/root", "PATH": "/usr/bin:/bin",
           "CLOUDSDK_CONFIG": "/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config",
           "CLOUDSDK_CORE_DISABLE_PROMPTS": "1", "LC_ALL": "C"}
    token = subprocess.check_output(
        [sdk, "--quiet", "--account=yasminparmar087@gmail.com", "--project=oldx-staging",
         "auth", "print-access-token"], env=env, stderr=subprocess.DEVNULL, timeout=25).decode().strip()
    need(bool(token) and not any(c.isspace() for c in token), "OWNER_CREDENTIAL_UNAVAILABLE")
    target.mkdir(mode=0o700)
    save(target / "claim.json", encode({"approval": approval, "readLabels": sorted(chosen)}))
    results = {}
    opener = build_opener(ProxyHandler({}), NoRedirect())
    for label in sorted(chosen):
        need(datetime.now(timezone.utc) < CUTOFF, "READ_WINDOW_EXPIRED")
        url, body = CALLS[label]
        request = Request(url, data=None if body is None else encode(body), headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json",
        })
        try:
            with opener.open(request, timeout=12) as response:
                raw = response.read(1024 * 1024 + 1)
                need(response.status == 200 and 0 < len(raw) <= 1024 * 1024, "RESPONSE_INVALID")
        except HTTPError as error:
            results[label] = {"http": error.code, "status": "HOLD"}
            save(target / (label + "-hold.json"), encode(results[label]))
            continue
        save(target / (label + ".json"), raw)
        value = json.loads(raw)
        result = {"sha256": sha(raw), "status": "REQUIRES_POLICY_REVIEW"}
        if label.endswith("Folders"):
            folder_count = len(value.get("items", []))
            need(value.get("kind") == "storage#managedFolders" and folder_count <= 100,
                 "MANAGED_FOLDER_RESPONSE_INVALID")
            result.update(listComplete=not value.get("nextPageToken"), count=folder_count)
        elif label.endswith("Metadata"):
            name = label.removesuffix("Metadata")
            need(value.get("name") == BUCKETS[name] and str(value.get("projectNumber")) == "38472235077",
                 "BUCKET_METADATA_TARGET_MISMATCH")
            config = value.get("iamConfiguration", {})
            result.update(ublaEnabled=config.get("uniformBucketLevelAccess", {}).get("enabled") is True,
                          publicAccessPrevention=config.get("publicAccessPrevention"))
        else:
            need(isinstance(value.get("etag"), str) and bool(value["etag"])
                 and value.get("version", 1) in (1, 3), "POLICY_RESPONSE_INVALID")
            bindings = value.get("bindings", [])
            need(isinstance(bindings, list) and (value.get("version") == 3 or
                 not any("condition" in item for item in bindings)), "POLICY_VERSION_MISMATCH")
            result.update(etagSha256=sha(value["etag"].encode()),
                          groupBindingCount=sum(any(member.startswith("group:") for member in item["members"])
                                                for item in bindings))
            if label != "projectPolicy":
                name = label.removesuffix("Policy")
                need(value.get("resourceId") == "projects/_/buckets/" + BUCKETS[name],
                     "BUCKET_POLICY_TARGET_MISMATCH")
                result["retainedEtagMatches"] = value["etag"] == storage[name.upper()]["etag"]
        results[label] = result
    save(target / "summary.json", encode(results))
    return results


def run():
    os.umask(0o077)
    need(os.geteuid() == 0 and len(sys.argv) >= 2, "OWNER_ROOT_REQUIRED")
    review = Path(sys.argv[1])
    info = review.lstat()
    need(review.is_absolute() and review.name.startswith("final-operational-7648420038-")
         and review.parent.name == ROOT_NAME and stat.S_ISDIR(info.st_mode)
         and info.st_uid == 0 and not info.st_mode & 0o077, "EXACT_PRIVATE_REVIEW_DIRECTORY_REQUIRED")
    completed = review / "publisher-reads-7648746312"
    publisher = document(completed / "summary.json", PUBLISHER_SUMMARY)
    need(publisher["roleShapeConfirmed"] is publisher["matchesReviewedBaseline"] is True
         and publisher["bindingCount"] == 0, "PUBLISHER_RECEIPT_MISMATCH")
    read(completed / "role.json", PUBLISHER_ROLE)
    read(completed / "policy.json", PUBLISHER_POLICY)

    approval = ""
    chosen = set()
    provided = {}
    for arg in sys.argv[2:]:
        label, sep, value = arg.partition("=")
        need(sep, "INVALID_ARGUMENT")
        if label == "--approval":
            need(not approval, "DUPLICATE_APPROVAL")
            approval = value
        elif label == "--read":
            need(not chosen and all(value.split(",")), "DUPLICATE_OR_EMPTY_READ_SCOPE")
            chosen = set(value.split(","))
        else:
            need(label in REFERENCES and label not in provided, "UNKNOWN_OR_DUPLICATE_REFERENCE")
            path, sep, pin = value.rpartition("@")
            need(bool(sep) and re.fullmatch(r"[0-9a-f]{64}", pin), "EXACT_REFERENCE_HASH_REQUIRED")
            provided[label] = sha(read(Path(path), pin))

    plan = document(review / "summary.json")
    need(plan["manifestSha256"] == "58cff04e042d3e03dc321061ab1a66eeb3a8a4802d46edd0faf7e4a910c4ec1a"
         and plan["ownerRiskDecision"] == "7648420038" and plan["pab"] == "UNKNOWN_INFO",
         "EXISTING_REVIEW_SCOPE_MISMATCH")
    for label, pin in plan["packetSha256"].items():
        need(label in {"publisher", "storage", "rollback", "configuration", "isolation"}, "PACKET_SCOPE_INVALID")
        read(review / (label + ".review.json"), pin)
    parent = review.parent
    index_name = "retained-evidence-index.candidate.json"
    proposal = document(parent / "pab-review-7597621759/pab-evidence-limitation.proposal.json",
                        "c9ae7bef6f5faf7d34bb193b25567d43ad7cb77043a669facb575fd245b0d91d")
    need(plan["verifiedCandidateHashes"] == proposal["priorCandidateHashes"], "CANDIDATE_HASH_SET_MISMATCH")
    index = document(parent / "offline-candidates-7596871421" / index_name,
                     proposal["priorCandidateHashes"][index_name])
    indexed = set(index.get("iamWriterEvidence", [])) | set(index.get("versionWriterEvidence", []))
    for key in ("configPayload", "releaseContract", "signingCustody", "roleBaseline", "fixtureReceipt"):
        indexed.update(index["schemaCandidates"].get(key, []))
    records = index["fileHashes"]
    need(len(records) <= 160 and isinstance(records, dict), "INDEX_SCOPE_INVALID")
    authenticated = set()
    for path, pin in records.items():
        if pin in indexed and pin not in authenticated:
            try:
                read(Path(path), pin)
            except (OSError, ValueError):
                continue
            authenticated.add(pin)
    storage = document(Path("/root/.local/state/bajuto-codex-storage-evidence.json"),
                       "45779c24cc5fbc8936102e01644819d61ae71356aa7eb48c0c519c5d394a6e86")
    config_raw = read(review / "configuration.review.json", plan["packetSha256"]["configuration"])
    need(not (chosen & provided.keys()), "RETAINED_READ_LABEL_MUST_NOT_REPLAY")
    need(bool(chosen) == bool(approval), "EXACT_SCOPE_AND_APPROVAL_PAIR_REQUIRED")
    results = provider_read_batch(review, approval, chosen, storage) if chosen else {}
    receipt = {
        "publisherReceipt": "7648843045", "publisherReadsConsumed": True,
        "retainedCandidateHashesAuthenticated": sorted(authenticated),
        "indexedHashesNotReauthenticated": sorted(indexed - authenticated),
        "suppliedReceiptHashes": provided, "unsuppliedReferences": sorted(REFERENCES - provided.keys()),
        "configurationReviewSha256": sha(config_raw), "storageReadResults": results,
        "effectiveStorageIsolation": "REVIEW_REQUIRED", "pab": "UNKNOWN_INFO",
        "productEnabled": False, "productionEnabled": False,
    }
    target = Path(tempfile.mkdtemp(prefix="storage-evidence-closure-", dir=review))
    raw = encode(receipt)
    save(target / "review-join.json", raw)
    print(json.dumps({**receipt, "reviewJoinSha256": sha(raw), "outputDirectory": str(target)}, sort_keys=True))


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit("HOLD_CHECK_PRIVATE_RECEIPTS_AND_SCOPE")
