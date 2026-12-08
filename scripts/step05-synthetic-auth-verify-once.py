#!/usr/bin/env python3
"""Owner-only authentication and point-read verification for three existing users."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

PROJECT = "oldx-staging"
RUN_ID = "b7522402129"
ROLES = ("seller", "buyer", "moderator")
AUTH = "https://identitytoolkit.googleapis.com/v1/accounts:"
DB = "projects/oldx-staging/databases/(default)/documents"
COLLECTIONS = ("marketplaceActors_v1", "marketplaceMediaPermissions_v1")
STATE = Path("/root/.local/state/bajuto-step05-synthetic-auth-verify-7522583995")
CONTINUATION = STATE.with_name("bajuto-step05-synthetic-auth-moderator-7523177473")
MODERATOR_NAME = "Bajuto Synthetic moderator"
PROVIDER_ERRORS = {
    "API_KEY_INVALID", "EMAIL_NOT_FOUND", "INVALID_EMAIL", "INVALID_ID_TOKEN",
    "INVALID_LOGIN_CREDENTIALS", "INVALID_PASSWORD", "OPERATION_NOT_ALLOWED",
    "PERMISSION_DENIED", "PROJECT_NOT_FOUND", "TOKEN_EXPIRED",
    "TOO_MANY_ATTEMPTS_TRY_LATER", "USER_DISABLED", "USER_NOT_FOUND",
}


class Hold(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    info = path.lstat()
    require(path.is_file() and not path.is_symlink() and info.st_uid == 0 and info.st_mode & 0o077 == 0,
            "ROOT_PRIVATE_INPUT_REQUIRED")
    return path.read_bytes()


def retained_secret(path, field, *, role=None, user=None):
    require(path.resolve().is_relative_to(Path("/root")), "OWNER_HOST_SECRET_PATH_REQUIRED")
    raw = private(path).decode().rstrip("\r\n")
    if raw.lstrip().startswith("{"):
        value = json.loads(raw)
        if role is not None and role in value:
            value = value[role]
        if isinstance(value, dict):
            if user is not None:
                for key in ("localId", "email"):
                    require(key not in value or value[key] == user[key], "RETAINED_CREDENTIAL_IDENTITY_MISMATCH")
            value = value[field]
    else:
        value = raw
    require(isinstance(value, str) and bool(value) and not any(c in value for c in "\r\n\x00"),
            "RETAINED_SECRET_FORMAT_INVALID")
    return value


def write(name, value, directory=STATE):
    path = directory / name
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    return sha(path.read_bytes())


def request(url, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        headers["x-goog-user-project"] = PROJECT
    req = Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=15) as response:
        return json.load(response)


def checked_request(stage, url, body, token=None):
    try:
        return request(url, body, token)
    except HTTPError as exc:
        with exc:
            try:
                error = json.loads(exc.read(8192))["error"]
                code = error.get("message", "").split(" : ", 1)[0]
            except (ValueError, KeyError, TypeError, AttributeError, OSError):
                code = None
        safe_code = code if isinstance(code, str) and code in PROVIDER_ERRORS else "UNCLASSIFIED_PROVIDER_ERROR"
        raise Hold(f"{stage}_HTTP_{exc.code}_{safe_code}") from None
    except (URLError, TimeoutError, OSError):
        raise Hold(f"{stage}_TRANSPORT_UNCONFIRMED") from None
    except ValueError:
        raise Hold(f"{stage}_RESPONSE_INVALID") from None


def authenticate(user, password, key, *, moderator_name=None):
    query = "?" + urlencode({"key": key})
    data = checked_request("SIGN_IN", AUTH + "signInWithPassword" + query,
                           {"email": user["email"], "password": password, "returnSecureToken": True})
    uid = user["localId"]
    require(isinstance(data, dict) and data.get("localId") == uid and data.get("email") == user["email"],
            "SIGN_IN_IDENTITY_MISMATCH")
    token = data.get("idToken")
    parts = token.split(".") if isinstance(token, str) else []
    require(len(parts) == 3, "TOKEN_FORMAT_INVALID")
    header, payload, signature = parts
    require(bool(header and payload and signature), "TOKEN_FORMAT_INVALID")
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        raise Hold("TOKEN_PAYLOAD_INVALID") from None
    require(isinstance(claims, dict), "TOKEN_PAYLOAD_INVALID")
    firebase = claims.get("firebase")
    require(claims.get("aud") == PROJECT and claims.get("iss") == f"https://securetoken.google.com/{PROJECT}"
            and claims.get("sub") == uid and claims.get("email") == user["email"]
            and isinstance(firebase, dict) and firebase.get("sign_in_provider") == "password"
            and not firebase.get("tenant") and type(claims.get("exp")) is int and claims["exp"] > time.time(),
            "TOKEN_PROJECT_OR_SUBJECT_MISMATCH")
    standard = {"iss", "aud", "auth_time", "user_id", "sub", "iat", "exp", "email", "email_verified",
                "firebase", "jti", "nbf"}
    if moderator_name is not None and "name" in claims:
        require(claims["name"] == moderator_name, "MODERATOR_TOKEN_NAME_MISMATCH")
        standard.add("name")
    require(not set(claims) - standard, "UNEXPECTED_AUTH_CLAIMS")
    lookup = checked_request("TOKEN_LOOKUP", AUTH + "lookup" + query, {"idToken": token})
    rows = lookup.get("users") if isinstance(lookup, dict) else None
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
            and rows[0].get("localId") == uid and rows[0].get("email") == user["email"]
            and rows[0].get("disabled", False) is False, "AUTH_LOOKUP_IDENTITY_OR_ENABLED_MISMATCH")
    if moderator_name is not None:
        require(rows[0].get("displayName") == moderator_name, "MODERATOR_LOOKUP_NAME_MISMATCH")
    try:
        custom = json.loads(rows[0].get("customAttributes") or "{}")
    except (ValueError, TypeError):
        raise Hold("AUTH_LOOKUP_CUSTOM_CLAIMS_INVALID") from None
    require(custom == {}, "AUTH_LOOKUP_CUSTOM_CLAIMS_PRESENT")


def scoped_roles(users, namespace, token):
    names = {(role, col): f"{DB}/{col}/{namespace}{user['localId']}"
             for role, user in users.items() for col in COLLECTIONS}
    rows = checked_request("SCOPED_ROLE_READ", "https://firestore.googleapis.com/v1/" + DB + ":batchGet",
                           {"documents": list(names.values())}, token)
    require(isinstance(rows, list), "ROLE_BATCH_FORMAT_INVALID")
    documents = {}
    for row in rows:
        found = row.get("found")
        name = found["name"] if found else row["missing"]
        require(name in names.values() and name not in documents, "UNEXPECTED_ROLE_DOCUMENT")
        documents[name] = found
    require(set(documents) == set(names.values()), "INCOMPLETE_ROLE_BATCH")
    outcomes = {}
    for role, user in users.items():
        for col, allowed in zip(COLLECTIONS, (
            {"canWrite", "canPublish"} if role == "seller" else set(),
            {"canModerate"} if role == "moderator" else set(),
        )):
            doc = documents[names[(role, col)]]
            fields = doc.get("fields", {}) if doc else {}
            enabled = {k for k, v in fields.items() if k.startswith("can") and v == {"booleanValue": True}}
            if not allowed and not doc:
                result = "NO_SCOPED_GRANT"
            elif (fields.get("uid") == {"stringValue": user["localId"]} and enabled == allowed
                  and "privacyRestriction" not in fields
                  and (not allowed or fields.get("suspended") == {"booleanValue": False})):
                result = "SCOPED_ROLE_MATCH" if allowed else "NO_SCOPED_GRANT"
            else:
                result = "SCOPED_ROLE_HOLD"
            outcomes[f"{role}:{col}"] = {"result": result, "updateTime": doc.get("updateTime") if doc else None}
    return outcomes


def retained_partial(users, attempt):
    attempt_bytes = private(STATE / "attempt.json")
    require(json.loads(attempt_bytes) == attempt, "ORIGINAL_ATTEMPT_SELECTION_MISMATCH")
    require(json.loads(private(STATE / "moderator-auth-intent.json")) == {"role": "moderator"}
            and not (STATE / "moderator-auth.json").exists()
            and not (STATE / "authenticated-identities.json").exists(), "MODERATOR_CONTINUATION_NOT_PENDING")
    hashes = {"attempt": sha(attempt_bytes)}
    for role in ("seller", "buyer"):
        raw = private(STATE / f"{role}-auth.json")
        require(json.loads(raw) == {"uid": users[role]["localId"], "enabled": True, "provider": "password"},
                f"RETAINED_{role.upper()}_AUTH_RECEIPT_MISMATCH")
        hashes[role] = sha(raw)
    return hashes


def main():
    require(os.geteuid() == 0, "OWNER_ROOT_REQUIRED")
    os.umask(0o077)
    continuation = sys.argv[2:] == ["--moderator-continuation"]
    require(len(sys.argv) == 2 or continuation, "USAGE_SELECTION_OPTIONAL_MODERATOR_CONTINUATION")
    selection = json.loads(private(Path(sys.argv[1])))
    run_id = selection["runId"]
    require(run_id == RUN_ID and set(selection["createReceipts"]) == set(ROLES)
            and set(selection["credentialFiles"]) == set(ROLES), "EXACT_REHEARSAL_SELECTION_REQUIRED")
    users, hashes = {}, {}
    for role in ROLES:
        raw = private(Path(selection["createReceipts"][role]))
        user = json.loads(raw)
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user["localId"])
                and re.fullmatch(r"[^@\s]+@[^@\s]+", user["email"]), "CREATE_RECEIPT_IDENTITY_INVALID")
        users[role] = user
        hashes[role] = sha(raw)
    require(len({user["localId"] for user in users.values()}) == 3
            and len({user["email"] for user in users.values()}) == 3
            and all(users[r]["localId"] == f"synthetic-c2-{run_id}-{r}" for r in ("seller", "buyer")),
            "EXISTING_UIDS_DO_NOT_MATCH_REHEARSAL_CONTRACT")
    client_bytes = private(Path(selection["clientOwnershipReceipt"]))
    client = json.loads(client_bytes)
    client_id = client["evidence"]["uniqueId"]
    require(client["event"] == "OWNERSHIP" and client["slot"] == "account_client"
            and client["evidence"]["email"] == f"oldx-step05-v2-client@{PROJECT}.iam.gserviceaccount.com"
            and re.fullmatch(r"\d{21}", client_id)
            and client_id not in {user["localId"] for user in users.values()}, "CLIENT_OWNERSHIP_MISMATCH")
    attempt = {"project": PROJECT, "runId": run_id, "creationHashes": hashes,
               "clientOwnershipSha256": sha(client_bytes)}
    directory = CONTINUATION if continuation else STATE
    require(not directory.exists(), "BATCH_ALREADY_STARTED_PRESERVE_RECEIPTS")
    previous = retained_partial(users, attempt) if continuation else {}
    if continuation:
        require(users["moderator"].get("displayName", MODERATOR_NAME) == MODERATOR_NAME,
                "RETAINED_MODERATOR_METADATA_MISMATCH")
    pending = ("moderator",) if continuation else ROLES
    key = retained_secret(Path(selection["webApiKeyFile"]), "apiKey")
    passwords = {role: retained_secret(Path(selection["credentialFiles"][role]), "password",
                                       role=role, user=users[role]) for role in pending}
    token = subprocess.run(["gcloud", "auth", "print-access-token", "--account", selection["readerAccount"]],
                           check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    require(token and not any(c.isspace() for c in token), "EXISTING_READER_CREDENTIAL_UNAVAILABLE")
    directory.mkdir(mode=0o700)
    write("attempt.json", {**attempt, "retainedAuthSha256": previous} if continuation else attempt, directory)
    for role in pending:
        user = users[role]
        write(f"{role}-auth-intent.json", {"role": role}, directory)
        try:
            authenticate(user, passwords.pop(role), key, moderator_name=MODERATOR_NAME if continuation else None)
        except Hold as exc:
            write(f"{role}-auth-hold.json", {"stage": "authentication", "reason": str(exc)}, directory)
            raise Hold(f"{role.upper()}_{exc}") from None
        except Exception:
            write(f"{role}-auth-hold.json", {"stage": "authentication", "reason": "RESPONSE_UNCONFIRMED"}, directory)
            raise Hold(f"{role.upper()}_AUTH_UNCONFIRMED") from None
        write(f"{role}-auth.json", {"uid": user["localId"], "enabled": True, "provider": "password"}, directory)
    if continuation:
        write("scoped-role-intent.json", {"exactDocuments": 6}, directory)
    try:
        outcome = scoped_roles(users, "rehearsal_" + sha(run_id.encode())[:32] + "_", token)
    except Hold as exc:
        write("scoped-role-hold.json", {"stage": "scoped-role-read", "reason": str(exc)}, directory)
        raise
    except Exception:
        write("scoped-role-hold.json", {"stage": "scoped-role-read", "reason": "RESPONSE_UNCONFIRMED"}, directory)
        raise Hold("SCOPED_ROLE_RESPONSE_UNCONFIRMED") from None
    roles_match = all(row["result"] != "SCOPED_ROLE_HOLD" for row in outcome.values())
    result = write("authenticated-identities.json", {
        "project": PROJECT, "runId": run_id, "clientSubject": client_id,
        **{role + "Uid": user["localId"] for role, user in users.items()},
        "checkedAt": datetime.now(timezone.utc).isoformat(),
        "roles": outcome, "scopedRolesVerified": roles_match,
        "creationHashes": hashes, "clientOwnershipSha256": sha(client_bytes),
        **({"retainedAuthSha256": previous} if continuation else {}),
    }, directory)
    print("THREE_EXACT_STAGING_AUTH_IDENTITIES_VERIFIED")
    print("SCOPED_ROLE_RECORDS_VERIFIED" if roles_match else "SCOPED_ROLE_RECORDS_HOLD")
    print("PRIVATE_AUTHENTICATED_IDENTITIES_SHA256=" + result)


if __name__ == "__main__":
    try:
        main()
    except Hold as exc:
        sys.exit(f"HOLD {exc}; PRESERVE_PRIVATE_RECEIPTS; NO_REPLAY")
    except Exception:
        sys.exit("HOLD BATCH_UNCONFIRMED; PRESERVE_PRIVATE_RECEIPTS; NO_REPLAY")
