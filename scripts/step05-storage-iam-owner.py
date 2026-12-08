#!/usr/bin/env python3
"""Apply or reverse the separately approved two-bucket Storage IAM delta."""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

PROJECT = "oldx-staging"
NEW_ROLE = "projects/oldx-staging/roles/bajutoStep05ObjectCreate"
EVIDENCE = Path("/root/.local/state/bajuto-codex-storage-evidence.json")
STATE = Path("/root/.local/state/bajuto-step05-storage-iam-7521477457")
PUBLISHER = "oldx-step05-v2-publisher"
BACKEND = "oldx-c2-product-backend"
TARGETS = {
    "ACTIVATION": ("oldx-staging-step05-v2-38472235077",
                   "4fca15fb3b9f1a620120649ec2a266bd6e52d5d92e75ac02845fdcd5fe8251ae",
                   ["oldx-c2-web-mediator", "oldx-c2-private-gateway", BACKEND, "oldx-c2-kms-reader"]),
    "FIXTURE": ("oldx-staging-step05-fixtures-38472235077",
                "cf75a36bcfcc5909045eca51aad5cbc9ad374a93dd39be33094f46c934b015e0", [BACKEND]),
}
VIEWER = "roles/storage.objectViewer"
VIEWER_PERMISSIONS = {
    "resourcemanager.projects.get", "resourcemanager.projects.list", "storage.folders.get",
    "storage.folders.list", "storage.managedFolders.get", "storage.managedFolders.list",
    "storage.objects.get", "storage.objects.list",
}
IAM = "https://iam.googleapis.com/v1/"
COMMON_OPERATOR_POLICY = "step05-private-synthetic-common-operator-v1"
COMMON_OPERATOR_APPROVAL = "7522020062"
FIXTURE_SHA256 = "22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c"
SCAN_RECEIPT_SHA256 = "763b96d03ca85b3dd0a054318f2c58d04aaba93e86c9401461102c6c87934b95"
RUNTIME_SUBJECTS = {"100779414920484819274", "107238619872767759560",
                    "106984791114720194680", "107336955065718475994"}


class Hold(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(condition, label):
    if not condition:
        raise Hold(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    info = path.stat()
    require(path.is_file() and info.st_uid == 0 and info.st_mode & 0o077 == 0,
            "PRIVATE_ROOT_INPUT_REQUIRED")
    return path.read_bytes()


def save(name, data):
    with (STATE / name).open("x") as file:
        json.dump(data, file, sort_keys=True)
        file.flush()
        os.fsync(file.fileno())


def signature(policy):
    return sorted(json.dumps({**b, "members": sorted(b["members"])}, sort_keys=True)
                  for b in policy["bindings"])


def email(account):
    return f"{account}@{PROJECT}.iam.gserviceaccount.com"


def review_custody(admission, receipt_bytes, evidence, now_ms):
    require(admission["accountableOperator"] == "Yasmin Parmar"
            and digest(receipt_bytes) == admission["custodySha256"],
            "OWNER_REVIEWED_CUSTODY_RECEIPT_REQUIRED")
    if "custodyPolicy" not in admission:
        require(admission.get("operatorAuthorityAndSeparationVerified") is True,
                "OWNER_REVIEWED_CUSTODY_RECEIPT_REQUIRED")
        return None

    require(admission["custodyPolicy"] == COMMON_OPERATOR_POLICY
            and admission.get("operatorAuthorityAndSeparationVerified") is not True
            and admission["cloudMutationApprovalComment"] != COMMON_OPERATOR_APPROVAL,
            "COMMON_OPERATOR_POLICY_SCOPE_INVALID")
    receipt = json.loads(receipt_bytes)
    require(receipt["policy"] == COMMON_OPERATOR_POLICY
            and receipt["policyApprovalComment"] == COMMON_OPERATOR_APPROVAL
            and receipt["project"] == PROJECT
            and receipt["operator"] == admission["accountableOperator"]
            and receipt["commonControlSelfApprovalRiskAccepted"] is True
            and receipt["independentCustodyOrModerationVerified"] is False
            and receipt["fixtureSha256"] == FIXTURE_SHA256
            and receipt["scanReceiptSha256"] == SCAN_RECEIPT_SHA256
            and receipt["paths"] == admission["paths"], "SYNTHETIC_CUSTODY_SCOPE_MISMATCH")

    publisher = evidence["publisher_authority"]["IDENTITY"]
    publisher_id = admission["publisherUniqueId"]
    client = receipt["clientSubject"]
    actors = [receipt[key] for key in ("sellerUid", "buyerUid", "moderatorUid")]
    require(publisher["email"] == email(PUBLISHER) and publisher["uniqueId"] == publisher_id
            and publisher.get("disabled", False) is False
            and receipt["publisherUniqueId"] == publisher_id
            and re.fullmatch(r"\d{21}", client)
            and publisher_id not in RUNTIME_SUBJECTS
            and client not in RUNTIME_SUBJECTS | {publisher_id}
            and all(isinstance(uid, str) and 0 < len(uid) <= 128 and uid.strip() == uid for uid in actors)
            and len(set(actors)) == 3 and not set(actors) & (RUNTIME_SUBJECTS | {client, publisher_id}),
            "SYNTHETIC_TECHNICAL_IDENTITIES_NOT_DISTINCT")

    starts, expires = receipt["startsAtMs"], receipt["expiresAtMs"]
    grant = receipt["publisherGrantReadback"]
    require(type(starts) is int and type(expires) is int and 0 < expires - starts <= 1_200_000
            and receipt["limits"] == {"products": 1, "photos": 1, "signAttempts": 6,
                                      "statusReads": 24, "requests": 20}
            and (admission["mode"] == "rollback" or starts <= now_ms < expires),
            "SYNTHETIC_REHEARSAL_WINDOW_OR_LIMITS_INVALID")
    require(grant["publisherUniqueId"] == publisher_id
            and grant["operator"] == receipt["operator"]
            and isinstance(receipt["operatorGooglePrincipal"], str)
            and re.fullmatch(r"user:[^@\s]+@[^@\s]+", receipt["operatorGooglePrincipal"])
            and grant["caller"] == receipt["operatorGooglePrincipal"]
            and grant["beforeEtag"] == evidence["publisher_authority"]["POLICY"]["etag"]
            and isinstance(grant["afterEtag"], str) and bool(grant["afterEtag"])
            and grant["afterEtag"] != grant["beforeEtag"]
            and grant["permissions"] == ["iam.serviceAccounts.getAccessToken"]
            and grant["startsAtMs"] == starts and grant["expiresAtMs"] == expires
            and type(grant["observedAtMs"]) is int
            and starts <= grant["observedAtMs"] <= now_ms and grant["observedAtMs"] < expires,
            "SCOPED_PUBLISHER_AUTHORITY_NOT_VERIFIED")
    references = receipt["evidenceSha256"]
    files = receipt["evidenceFiles"]
    require(set(references) == {"authenticatedIdentities", "publisherGrant", "authorization",
                                "audit", "durableStop", "cleanup"}
            and set(files) == set(references)
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                    and digest(private(Path(files[key]))) == value
                    for key, value in references.items()),
            "SYNTHETIC_CONTROL_EVIDENCE_REQUIRED")
    return {"policy": COMMON_OPERATOR_POLICY, "receiptSha256": admission["custodySha256"],
            "policyApprovalComment": COMMON_OPERATOR_APPROVAL, "expiresAtMs": expires,
            "residualRisk": "COMMON_HUMAN_CONTROL_CAN_SELF_APPROVE"}


def render(evidence, admission):
    publisher = evidence["publisher_records"]
    require(publisher == [{"email": email(PUBLISHER), "uniqueId": admission["publisherUniqueId"]}]
            and re.fullmatch(r"\d{21}", admission["publisherUniqueId"]), "PUBLISHER_IDENTITY_MISMATCH")
    role = admission["role"]
    require(re.fullmatch(r"projects/oldx-staging/roles/[A-Za-z0-9_.]{3,64}", role)
            and (admission["roleMode"] == "reuse" or
                 (admission["roleMode"] == "create" and role == NEW_ROLE)), "ROLE_SCOPE_MISMATCH")
    policies = {}
    for key, (bucket, path_hash, readers) in TARGETS.items():
        path = admission["paths"][key]
        before = evidence[key]
        require(digest(path.encode()) == path_hash and before["resourceId"] == f"projects/_/buckets/{bucket}"
                and before["etag"], "BUCKET_OR_OBJECT_SCOPE_MISMATCH")
        condition = f"resource.type == 'storage.googleapis.com/Object' && resource.name == '{before['resourceId']}/objects/{path}'"
        additions = [
            {"role": grant, "members": [f"serviceAccount:{email(a)}" for a in accounts],
             "condition": {"title": f"step05_{key.lower()}_{suffix}", "expression": condition}}
            for grant, accounts, suffix in ((role, [PUBLISHER], "create"), (VIEWER, readers, "get"))
        ]
        titles = {b["condition"]["title"] for b in additions}
        require(not any(b.get("condition", {}).get("title") in titles for b in before["bindings"]),
                "RETAINED_BINDING_TITLE_COLLISION")
        policies[key] = {"before": before, "after": {
            "version": 3, "etag": before["etag"], "bindings": before["bindings"] + additions}}
    return policies


def main():
    require(os.geteuid() == 0, "OWNER_ROOT_REQUIRED")
    os.umask(0o077)
    mode, admission_arg, expected_hash = sys.argv[1:]
    require(mode in {"apply", "rollback"}, "MODE_INVALID")
    admission_bytes = private(Path(admission_arg))
    require(digest(admission_bytes) == expected_hash, "APPROVED_ADMISSION_HASH_MISMATCH")
    admission = json.loads(admission_bytes)
    approval = admission["cloudMutationApprovalComment"]
    require(re.fullmatch(r"[0-9]+", approval) and int(approval) > 7521477457
            and admission["mode"] == mode, "SEPARATE_EXACT_MUTATION_APPROVAL_REQUIRED")
    evidence_bytes = private(EVIDENCE)
    require(digest(evidence_bytes) == admission["evidenceSha256"], "RETAINED_EVIDENCE_HASH_MISMATCH")
    evidence = json.loads(evidence_bytes)
    custody = review_custody(admission, private(Path(admission["custodyReceipt"])), evidence,
                             time.time_ns() // 1_000_000)
    policies = render(evidence, admission)
    role = admission["role"]
    require(not (STATE / f"{mode}-attempt.json").exists(), "ATTEMPT_ALREADY_RECORDED")
    token = subprocess.run(["gcloud", "auth", "print-access-token", "--account", admission["iamActor"]],
                           capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    require(token and not any(c.isspace() for c in token), "OWNER_TOKEN_UNAVAILABLE")
    client = build_opener(ProxyHandler({}), NoRedirect())

    def api(url, method="GET", payload=None):
        req = Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                      method=method, headers={"Authorization": f"Bearer {token}",
                                              "Content-Type": "application/json"})
        with client.open(req, timeout=25) as response:
            return json.load(response)

    def bucket_url(key):
        return f"https://storage.googleapis.com/storage/v1/b/{TARGETS[key][0]}/iam"

    def read(key):
        return api(bucket_url(key) + "?optionsRequestedPolicyVersion=3")

    def same(observed, expected):
        return bool(observed.get("etag")) and signature(observed) == signature(expected)

    def postwrite(key, expected, response, label):
        observed = read(key)
        require(same(observed, expected) and observed["etag"] == response["etag"]
                and (label != "after" or observed.get("version") == 3), "BUCKET_READBACK_MISMATCH")
        save(f"{key}-{label}.json", observed)

    role_url = IAM + role
    if mode == "apply":
        for key, pair in policies.items():
            current = read(key)
            require(same(current, pair["before"]) and current["etag"] == pair["before"]["etag"],
                    "BUCKET_PRECONDITION_DRIFT")
        viewer = api(IAM + VIEWER)
        require(set(viewer["includedPermissions"]) == VIEWER_PERMISSIONS, "VIEWER_ROLE_PERMISSIONS_DRIFT")
        if admission["roleMode"] == "create":
            # Check the complete staging custom-role list once before choosing creation.
            listed = api(IAM + f"projects/{PROJECT}/roles?view=FULL&showDeleted=true&pageSize=1000")
            require(not listed.get("nextPageToken"), "CUSTOM_ROLE_INVENTORY_INCOMPLETE")
            require(not any(r["name"] == role or
                            (not r.get("deleted") and r.get("stage") != "DISABLED"
                             and r.get("includedPermissions") == ["storage.objects.create"])
                            for r in listed.get("roles", [])), "ROLE_NAME_OCCUPIED_OR_REUSE_CANDIDATE_FOUND")
            permissions = json.loads(subprocess.run(
                ["gcloud", "iam", "list-testable-permissions",
                 "//cloudresourcemanager.googleapis.com/projects/oldx-staging",
                 "--filter=name=storage.objects.create", "--format=json",
                 "--account", admission["iamActor"]],
                capture_output=True, text=True, check=True, timeout=60,
            ).stdout)
            require(len(permissions) == 1 and permissions[0]["name"] == "storage.objects.create"
                    and permissions[0].get("customRolesSupportLevel", "SUPPORTED") == "SUPPORTED",
                    "CREATE_PERMISSION_CUSTOM_ROLE_SUPPORT_UNVERIFIED")
        else:
            existing = api(role_url)
            require(existing["name"] == role and existing.get("includedPermissions") == ["storage.objects.create"]
                    and not existing.get("deleted") and existing.get("stage") != "DISABLED", "REUSE_ROLE_MISMATCH")
        STATE.mkdir(mode=0o700, exist_ok=True)
        save("apply-attempt.json", {"approval": approval, "role": role, "policies": policies,
                                    "custody": custody})
        if admission["roleMode"] == "create":
            definition = {"title": "Bajuto Step05 Object Create",
                          "description": "Create the exact approved Step05 staging objects via conditional bucket bindings.",
                          "includedPermissions": ["storage.objects.create"], "stage": "GA"}
            require(custody is None or time.time_ns() // 1_000_000 < custody["expiresAtMs"],
                    "SYNTHETIC_REHEARSAL_WINDOW_EXPIRED")
            created = api(IAM + f"projects/{PROJECT}/roles", "POST",
                          {"roleId": role.rsplit("/", 1)[1], "role": definition})
            observed = api(role_url)
            require(observed["name"] == role and observed.get("etag") == created.get("etag")
                    and observed.get("etag") and observed.get("includedPermissions") == ["storage.objects.create"]
                    and observed.get("stage") == "GA" and not observed.get("deleted"), "CREATED_ROLE_READBACK_MISMATCH")
            save("created-role.json", observed)
        for key, pair in policies.items():
            require(custody is None or time.time_ns() // 1_000_000 < custody["expiresAtMs"],
                    "SYNTHETIC_REHEARSAL_WINDOW_EXPIRED")
            save(f"{key}-apply-intent.json", pair["after"])
            postwrite(key, pair["after"], api(bucket_url(key), "PUT", pair["after"]), "after")
    else:
        attempt = json.loads(private(STATE / "apply-attempt.json"))
        require(attempt["role"] == role and attempt["policies"] == policies
                and attempt.get("custody") == custody, "ROLLBACK_APPLY_SCOPE_MISMATCH")
        restore = {}
        for key in reversed(policies):
            pair = policies[key]
            live = read(key)
            snapshot = STATE / f"{key}-after.json"
            if snapshot.exists():
                saved = json.loads(private(snapshot))
                require(same(live, pair["after"]) and live["etag"] == saved["etag"], "ROLLBACK_BUCKET_DRIFT")
                restore[key] = {"version": 3, "bindings": pair["before"]["bindings"], "etag": live["etag"]}
            else:
                require(same(live, pair["before"]) and live["etag"] == pair["before"]["etag"],
                        "AMBIGUOUS_WRITE_RECONCILE_PRIVATELY")
        created_path = STATE / "created-role.json"
        created = json.loads(private(created_path)) if created_path.exists() else None
        if admission["roleMode"] == "create":
            require(created and admission["noOtherRoleBindingsVerified"] is True,
                    "CREATED_ROLE_OWNERSHIP_OR_EXCLUSIVE_USE_UNVERIFIED")
            current = api(role_url)
            require(current["etag"] == created["etag"] and not current.get("deleted"), "ROLLBACK_ROLE_DRIFT")
        else:
            require(not created, "ROLLBACK_ROLE_MODE_MISMATCH")
        save("rollback-attempt.json", {"approval": approval})
        for key, policy in restore.items():
            postwrite(key, policy, api(bucket_url(key), "PUT", policy), "restored")
        if created:
            query = urlencode({"etag": created["etag"]})
            deleted = api(role_url + "?" + query, "DELETE")
            observed = api(role_url)
            require(deleted.get("deleted") is True and observed.get("deleted") is True
                    and deleted.get("etag") and observed.get("etag") == deleted["etag"], "ROLE_DELETE_READBACK_UNKNOWN")
            save("deleted-role.json", observed)
    print(f"{mode.upper()}_DIRECT_POLICY_READBACK_VERIFIED; EFFECTIVE_ISOLATION_REMAINS_GATED; PRODUCT_PRODUCTION_OFF")


if __name__ == "__main__":
    try:
        main()
    except Hold as error:
        sys.exit(f"HOLD {error}")
    except Exception:
        sys.exit("HOLD EXECUTION_UNCONFIRMED_PRESERVE_PRIVATE_JOURNAL")
