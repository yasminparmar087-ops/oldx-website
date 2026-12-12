#!/usr/bin/env python3
"""Prepare one private Step05 review bundle from retained evidence, without API calls."""

import hashlib
import json
import os
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

MANIFEST_PIN = "58cff04e042d3e03dc321061ab1a66eeb3a8a4802d46edd0faf7e4a910c4ec1a"
RUNNER_PIN = "217074e51cad36ffaa9bfb32b6560e6e053aef0c5dfb421b60483e94e8b37821"
PAB_PIN = "c9ae7bef6f5faf7d34bb193b25567d43ad7cb77043a669facb575fd245b0d91d"
ROLE_PIN = "5829cc22f841ffb8b6f16da74e892c6ae1c13b9cbebd515225a721615f81e404"
PROJECTION_PIN = "fb47de648efb13d4d2eaea068e4a052d79f34098056cde30079676b642b4daa7"
ISOLATION_PIN = "eedec83f80cef2f605956d053a97c0f2a03f951709f09af76b8e5305329a27ed"
STORAGE_PIN = "45779c24cc5fbc8936102e01644819d61ae71356aa7eb48c0c519c5d394a6e86"
PUBLISHER_ROLE = "projects/oldx-staging/roles/oldxServiceAccountAccessTokenCreator"
OPERATOR = "yasminparmar087@gmail.com"
APPROVAL = "7648420038"
CANDIDATES = (
    "audit-control", "durableStop-control", "cleanup-control", "custody-bindings",
    "release-bindings", "admission-fields", "retained-evidence-index",
)
OPTIONAL_REFS = {
    "effectiveIsolation", "publisherRoleCurrent", "publisherPolicyCurrent", "iamWriter",
    "versionWriter", "signingCustody", "configPayload", "trustPayload", "releaseContract",
    "roleBaseline", "fixtureReceipt", "rollbackPlan",
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def decode(data):
    def unique(items):
        result = dict(items)
        require(len(items) == len(result), "DUPLICATE_JSON_KEY")
        return result

    return json.loads(data, object_pairs_hook=unique)


def load(path, pin=None, owners=(0,)):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid in owners and not info.st_mode & 0o077
                and 0 < info.st_size <= 4 * 1024 * 1024, "PRIVATE_INPUT_REQUIRED")
        raw = stream.read(info.st_size + 1)
        require(len(raw) == info.st_size and (pin is None or digest(raw) == pin), "INPUT_HASH_MISMATCH")
    return decode(raw), digest(raw)


def utc(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def stamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def save(directory, name, record):
    raw = encode(record)
    with (directory / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return digest(raw)


def prepare(root, manifest_path, refs):
    require(os.geteuid() == 0, "OWNER_ROOT_REQUIRED")
    require(root.is_absolute() and root.name == "bajuto-step05-admission-7527923608-5vio7dul",
            "EXACT_DRAFT_DIRECTORY_REQUIRED")
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
            "PRIVATE_DRAFT_DIRECTORY_REQUIRED")
    repo = Path(__file__).resolve().parent.parent
    raw_runner = (repo / "scripts/step05-storage-iam-owner.py").read_bytes()
    require(digest(raw_runner) == RUNNER_PIN, "STORAGE_RUNNER_PIN_MISMATCH")
    runner = {"__name__": "step05_offline_renderer"}
    exec(compile(raw_runner, "step05-storage-iam-owner.py", "exec"), runner)
    manifest, _ = load(manifest_path, MANIFEST_PIN, (0, 1001))
    expiry = min(utc(manifest["evidenceNotAfterUtc"]), utc("2026-12-14T06:22:59Z"))
    start = max(utc("2026-12-12T08:37:30Z"), utc("2026-12-12T08:38:08Z"))
    require(start <= datetime.now(timezone.utc) < expiry and manifest["pabState"] == "UNKNOWN_INFO"
            and manifest["productEnabled"] is manifest["productionEnabled"] is False,
            "FRESH_REVIEW_WINDOW_REQUIRED")

    pab_dir = root / "pab-review-7597621759"
    pab, _ = load(pab_dir / "pab-evidence-limitation.proposal.json", PAB_PIN)
    require(len(pab["exactAuthorityRows"]) == 5 and
            all(row["providerStates"]["overall"] == row["providerStates"]["pab"].removeprefix("PAB_ACCESS_STATE_")
                == "UNKNOWN_INFO" for row in pab["exactAuthorityRows"].values()), "PAB_STATE_MISMATCH")
    role, _ = load(pab_dir / "minimum-role.candidate.json", ROLE_PIN)
    projection, _ = load(pab_dir / "storage-projection.candidate.json", PROJECTION_PIN)
    require(role["name"] == runner["NEW_ROLE"] and role["includedPermissions"] == ["storage.objects.create"],
            "STORAGE_ROLE_MISMATCH")
    candidates = {}
    for label in CANDIDATES:
        name = f"{label}.candidate.json"
        candidates[label], _ = load(root / "offline-candidates-7596871421" / name,
                                    pab["priorCandidateHashes"][name])

    _, admission_pin = load(root / "admission-draft.json",
                            "b59f0780456e48ea5cbd0db8854259d20547c499611cff85b822c4c0e9f75876")
    _, custody_pin = load(root / "custody-draft.json",
                          "eed4f05949b5b698d80535629054967fa951ce2e4e0a9a97873ddf4d348d385b")
    _, _ = load(root / "storage-isolation-review.json", ISOLATION_PIN)
    storage, _ = load(runner["EVIDENCE"], STORAGE_PIN)
    fields = projection["admissionFields"]
    policies = runner["render"](storage, fields)
    require(policies == projection["policies"], "RENDERED_STORAGE_PROJECTION_MISMATCH")
    inventory, _ = load(root / "authority-read-7597223459/current-role-inventory.json",
                        pab["currentRoleInventorySha256"])
    require(inventory["complete"] is True and inventory["project"] == "oldx-staging",
            "INCOMPLETE_RETAINED_ROLE_INVENTORY")
    load(root / "authority-read-7597223459/create-permission-support.json", pab["permissionSupportSha256"])
    token_roles = [entry for entry in inventory["roles"] if entry["name"] == PUBLISHER_ROLE]
    require(len(token_roles) == 1, "TOKEN_ROLE_NOT_UNIQUE")
    token_role = token_roles[0]
    publisher = storage["publisher_authority"]
    before = publisher["POLICY"]
    require(before["etag"] and publisher["IDENTITY"]["uniqueId"] == fields["publisherUniqueId"],
            "PUBLISHER_BASELINE_MISMATCH")
    require(not any(binding.get("condition", {}).get("title") == "step05_publisher_synthetic_rehearsal_window"
                    for binding in before.get("bindings", [])), "PUBLISHER_CONDITION_COLLISION")

    optional = {}
    for argument in refs:
        label, sep, location = argument.partition("=")
        path = Path(location)
        require(sep and label in OPTIONAL_REFS and label not in optional and path.is_absolute(),
                "INVALID_EXACT_OPTIONAL_REFERENCE")
        optional[label] = load(path)
    if "publisherRoleCurrent" in optional:
        token_role = optional["publisherRoleCurrent"][0]
    token_shape = (token_role.get("name") == PUBLISHER_ROLE and token_role.get("stage") == "GA"
                   and token_role.get("deleted", False) is False
                   and token_role.get("includedPermissions") == ["iam.serviceAccounts.getAccessToken"])
    if "publisherPolicyCurrent" in optional:
        observed = optional["publisherPolicyCurrent"][0]
        require(observed["etag"] == before["etag"] and observed.get("bindings", []) == before.get("bindings", []),
                "PUBLISHER_BASELINE_DRIFT")

    release = candidates["release-bindings"]
    template = decode((repo / "deployment/four-role/runtime-config.example.json").read_bytes())["configuration"]
    roles = {}
    for name, entry in template["roles"].items():
        image = release["fourRoleImages"][name]
        require(image.endswith("@sha256:" + manifest["images"][name]["imageSha256"]), "ROLE_IMAGE_MISMATCH")
        roles[name] = {
            "image": image, "principal": entry["principal"], "uid": entry["uid"],
            "configMount": "/run/oldx/config/runtime.json", "configVersion": None,
            "trustMount": "/run/oldx/trust/controller-spki.sha256", "trustVersion": None,
            "serviceUid": None, "revision": None, "privateOrigin": None,
        }
    roles["backend"]["cursor"] = {"version": 1, "mount": "/run/oldx/cursor/cursor-key"}
    require(release["sourceRevision"] == manifest["sourceRevision"], "SOURCE_REVISION_MISMATCH")

    out = Path(tempfile.mkdtemp(prefix="final-operational-7648420038-", dir=root))
    command_scopes = {
        "publisher": {"role": PUBLISHER_ROLE, "roleShapeInRetainedOrSuppliedRecord": token_shape,
                      "roleRecord": token_role, "numericAccount": fields["publisherUniqueId"],
                      "member": "user:" + OPERATOR, "beforePolicy": before,
                      "conditionTitle": "step05_publisher_synthetic_rehearsal_window",
                      "conditionExpressionTemplate": 'request.time >= timestamp("<approved UTC start>") && request.time < timestamp("<approved UTC expiry>")',
                      "updateMask": "bindings,etag", "postWriteEtag": None, "positiveReadback": None},
        "storage": {"admissionFields": fields, "policies": policies, "minimumRole": role,
                    "custodyBindings": candidates["custody-bindings"], "finalCustodySha256": None,
                    "approvalComment": None},
        "rollback": {"publisherBaseline": before, "storageBaselines": {k: v["before"] for k,v in policies.items()},
                     "bucketOrder": ["FIXTURE", "ACTIVATION"], "useVerifiedPostWriteEtags": True,
                     "preserveReusedPublisherRole": True, "deleteAttemptOwnedStorageRoleOnly": True},
        "configuration": {"sourceRevision": release["sourceRevision"], "roles": roles,
                          "productReleaseImages": release["productReleaseImages"],
                          "secretProject": "38472235077", "configSecret": "oldx-step05-v2-config",
                          "trustSecret": "oldx-step05-v2-trust", "fixtureGeneration": release["fixtureGeneration"],
                          "productEnabled": False, "productionEnabled": False, "ingress": "internal",
                          "invokerIamEnforced": True, "vpcEgress": "all-traffic", "privateGoogleAccess": True,
                          "oldSharedTrafficPercent": 100, "candidateSharedTrafficPercent": 0},
    }
    packet_digests = {
        name: save(out, f"{name}.review.json", {"reviewOnly": True, "ownerRiskDecision": APPROVAL, **document})
        for name, document in command_scopes.items()
    }
    isolation = {
        "reviewOnly": True, "historicalIsolationSha256": ISOLATION_PIN,
        "legacyBuilderBucketList": {"ACTIVATION": "CONDITIONAL_PAB_UNKNOWN", "FIXTURE": "CONDITIONAL_PAB_UNKNOWN"},
        "legacyBuilderReservedObjectGetCreateUpdateDelete": {"ACTIVATION": "PREVIOUS_REQUEST_INVALID",
                                                             "FIXTURE": "PREVIOUS_REQUEST_INVALID"},
        "adjacentObjectEffectiveNegatives": "UNRESOLVED",
        "projectedGrants": {"publisher": "EXACT_OBJECT_CREATE_ONLY", "activation": "FOUR_RUNTIME_GET",
                            "fixture": "BACKEND_GET"},
        "residualPaths": ["Owner", "Firestore service agent", "common operator"],
        "residualDispositionComments": ["7527923608", "7527971030"],
        "exclusiveIsolationVerified": False, "independentCustodyVerified": False,
        "newEvidence": optional.get("effectiveIsolation", (None, None))[1],
    }
    packet_digests["isolation"] = save(out, "isolation.review.json", isolation)
    summary = {
        "state": "OFFLINE_PREPARED_EXECUTION_HOLD", "ownerRiskDecision": APPROVAL, "manifestSha256": MANIFEST_PIN,
        "expiresAtExclusive": stamp(expiry), "latestPossibleTwentyMinuteStartUpperBound": stamp(expiry - timedelta(minutes=20)),
        "earlierEvidenceDeadlinesStillApply": True, "pab": "UNKNOWN_INFO",
        "verifiedCandidateHashes": pab["priorCandidateHashes"], "admissionDraftSha256": admission_pin,
        "custodyDraftSha256": custody_pin, "packetSha256": packet_digests,
        "optionalInputHashesForReview": {label: item[1] for label, item in optional.items()},
        "publisherRoleShapeConfirmed": token_shape,
        "pending": ["EFFECTIVE_STORAGE_ISOLATION", "CURRENT_ROLE_AND_POLICY_SUITABILITY",
                    "EXACT_WRITER_AND_SIGNING_CUSTODY", "FINAL_PAYLOADS_AND_BASELINES",
                    "SEPARATE_APPROVALS_AND_ACTUAL_READBACKS"],
        "productEnabled": False, "productionEnabled": False,
    }
    return out, summary


def main():
    require(len(sys.argv) >= 3, "EXPECTED_DRAFT_DIRECTORY_AND_APPROVED_MANIFEST")
    os.umask(0o077)
    out, summary = prepare(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:])
    pin = save(out, "summary.json", summary)
    print(json.dumps({**summary, "summarySha256": pin, "outputDirectory": str(out)}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        label = str(error)
        print(label if label.isascii() and label.replace("_", "").isalnum() and label.isupper()
              else "PRIVATE_INPUT_INVALID", file=sys.stderr)
        sys.exit(1)
    except (KeyError, OSError, TypeError):
        print("PRIVATE_INPUT_INACCESSIBLE_OR_SCHEMA_UNRESOLVED", file=sys.stderr)
        sys.exit(1)
