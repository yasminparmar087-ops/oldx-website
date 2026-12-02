#!/usr/bin/env python3
"""A2N: read-only OCI 1.1 referrers discovery for four frozen A2J child digests.

Default-OFF; requires a NEW distinct owner consent. No Docker, Cloud writes,
registry push, signing, image pulls, SBOM/Grype, IAM, secret reads, or deploy.
Referrer metadata existence does NOT establish valid signature/provenance.
No retry/redirect; don't log access token or raw private registry JSON.
"""
import json
import os
import platform
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

APPROVAL = "--owner-approve-a2n-four-current-a2j-referrers-readonly"
SDK = Path("/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud")
CONFIG = Path("/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config")
PROJECT = "oldx-staging"
ACCOUNT = "yasminparmar087@gmail.com"
REGISTRY = "asia-south1-docker.pkg.dev"
REPOSITORY = "oldx-staging-images"
CHILDREN = {
    "mediator": ("oldx-c2-mediator-h2ah", "11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0"),
    "gateway": ("oldx-c2-gateway-h2ah", "ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478"),
    "backend": ("oldx-c2-backend-h2ah", "86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea"),
    "reader": ("oldx-c2-kms-reader", "d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e"),
}
INDEX_MEDIA = "application/vnd.oci.image.index.v1+json"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_JSON = 1024 * 1024

class Stop(Exception):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def summarize_index(raw):
    if not 0 < len(raw) <= MAX_JSON:
        raise Stop("REFERRERS_RESPONSE_SIZE")
    try:
        obj = json.loads(raw)
    except (UnicodeError, ValueError) as exc:
        raise Stop("REFERRERS_JSON_MALFORMED") from exc
    if not isinstance(obj, dict) or obj.get("schemaVersion") != 2:
        raise Stop("REFERRERS_SCHEMA_UNEXPECTED")
    if obj.get("mediaType") != INDEX_MEDIA:
        raise Stop("REFERRERS_MEDIA_TYPE_UNEXPECTED")
    entries = obj.get("manifests")
    if not isinstance(entries, list) or len(entries) > 200:
        raise Stop("REFERRERS_DESCRIPTORS_INVALID")
    categorized = {"signature_hints": 0, "attestation_hints": 0, "untyped": 0}
    for item in entries:
        if not isinstance(item, dict) or not DIGEST.fullmatch(str(item.get("digest", ""))):
            raise Stop("REFERRERS_DESCRIPTOR_BAD_DIGEST")
        if not isinstance(item.get("mediaType"), str) or len(item["mediaType"]) > 200:
            raise Stop("REFERRERS_DESCRIPTOR_BAD_MEDIA_TYPE")
        typ = item.get("artifactType") or ""
        if not isinstance(typ, str) or len(typ) > 256:
            raise Stop("REFERRERS_DESCRIPTOR_BAD_ARTIFACT_TYPE")
        ty = typ.lower()
        if not ty:
            categorized["untyped"] += 1
        if any(h in ty for h in ("sigstore", "cosign", "signature")):
            categorized["signature_hints"] += 1
        if any(h in ty for h in ("attest", "in-toto", "slsa", "provenance")):
            categorized["attestation_hints"] += 1
    return len(entries), categorized


def acquire_token():
    if os.geteuid() != 0 or os.environ.get("WSL_DISTRO_NAME") != "OLDX-Ubuntu-24.04":
        raise Stop("OWNER_ROOT_WSL_REQUIRED")
    if "microsoft" not in platform.release().lower():
        raise Stop("WSL_KERNEL_NOT_VERIFIED")
    if not SDK.is_file() or not CONFIG.is_dir():
        raise Stop("VERIFIED_NATIVE_SDK_OR_CONFIG_ABSENT")
    env = os.environ.copy()
    env.update({"HOME": "/root", "CLOUDSDK_CONFIG": str(CONFIG),
                "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
                "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "1"})
    try:
        p = subprocess.run([str(SDK), "--project=" + PROJECT, "--account=" + ACCOUNT,
                            "auth", "print-access-token"],
                           input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=45, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Stop("EXISTING_AUTH_TOKEN_READ_UNAVAILABLE") from exc
    if p.returncode != 0:
        raise Stop("EXISTING_AUTH_TOKEN_READ_FAILED")
    token = p.stdout.decode("ascii", errors="strict").strip()
    if not 40 <= len(token) <= 8192 or "\n" in token or "\r" in token or " " in token:
        raise Stop("ACCESS_TOKEN_FORMAT_UNEXPECTED")
    return token


def main(args):
    if args != [APPROVAL]:
        print("DEFAULT_OFF_NEW_DISTINCT_A2N_OWNER_READ_APPROVAL_REQUIRED")
        return 2
    try:
        token = acquire_token()
        opener = urllib.request.build_opener(NoRedirect)
        completed = 0
        for role, (name, digest) in CHILDREN.items():
            # Four fixed HTTPS URLs; never use user-controlled paths or redirects.
            url = ("https://" + REGISTRY + "/v2/" + PROJECT + "/" + REPOSITORY
                   + "/" + name + "/referrers/sha256:" + digest)
            req = urllib.request.Request(url, headers={
                "Authorization": "Bearer " + token,
                "Accept": INDEX_MEDIA,
                "User-Agent": "oldx-a2n-referrers-readonly/1.0",
            }, method="GET")
            try:
                with opener.open(req, timeout=30) as response:
                    code = response.status
                    if code != 200:
                        raise Stop("REGISTRY_UNEXPECTED_HTTP_STATUS")
                    data = response.read(MAX_JSON + 1)
            except urllib.error.HTTPError as exc:
                # Never read body or print private server response.
                if exc.code in (401, 403):
                    raise Stop(f"REGISTRY_AUTH_DENIED_HTTP_{exc.code}") from None
                if exc.code in (404, 405):
                    raise Stop("REFERRERS_ENDPOINT_MISSING_OR_UNSUPPORTED_"
                               + str(exc.code) + "_LEGACY_FALLBACK_UNCHECKED") from None
                if 300 <= exc.code < 400:
                    raise Stop("REGISTRY_REDIRECT_REJECTED") from None
                raise Stop("REGISTRY_HTTP_" + str(exc.code)) from None
            except (OSError, TimeoutError, urllib.error.URLError) as exc:
                raise Stop("REGISTRY_NETWORK_OR_TLS_UNAVAILABLE") from exc
            count, hints = summarize_index(data)
            completed += 1
            print(f"A2N_{role.upper()}_HTTP=200 REFERRERS={count} "
                  f"SIGNATURE_TYPE_HINTS={hints['signature_hints']} "
                  f"ATTESTATION_TYPE_HINTS={hints['attestation_hints']} "
                  f"UNTYPED={hints['untyped']}", flush=True)
        print("A2N_FOUR_FIXED_READS_COMPLETED=" + str(completed))
        print("A2N_SIGNATURE_AND_BUILD_PROVENANCE=NOT_VERIFIED")
        print("A2N_ZERO_REFERRERS_DOES_NOT_PROVE_NO_LEGACY_ATTESTATION")
        print("A2N_NO_REGISTRY_WRITES_NO_DOCKER_NO_CLOUD_MUTATIONS_PRODUCTION_OFF")
        return 0
    except (Stop, ValueError, UnicodeError) as exc:
        reason = str(exc) if isinstance(exc, Stop) else "LOCAL_UNEXPECTED_PARSE_ERROR"
        print("STOP_A2N_NO_AUTO_RETRY " + reason)
        print("A2N_PROVENANCE=UNKNOWN_SECURITY_HOLD_PRODUCTION_OFF")
        return 2

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
