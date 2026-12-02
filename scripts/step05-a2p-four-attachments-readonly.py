#!/usr/bin/env python3
"""A2P: four exact A2J image targets, Artifact Registry Attachments LIST only.

Default OFF. Consumed A2N/A2O markers stay unchanged. A distinct A2P marker
must be created durably by the authorized owner runner before any token/GET.
HTTP response bodies, tokens, names, annotation values and file URLs are never printed.
This is metadata discovery, not image signing or provenance verification.
"""
import json
import os
import platform
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

APPROVAL = '--owner-approve-a2p-four-digest-attachments-readonly-once'
SDK = Path('/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud')
CONFIG = Path('/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config')
A2N = Path('/root/.oldx-step05-a2n-four-referrers-readonly-once-20261202')
A2O = Path('/root/.oldx-step05-a2o-mediator-shape-once-20261202')
MARK = Path('/root/.oldx-step05-a2p-four-attachments-readonly-once-20261202')
OWNER = 'yasminparmar087@gmail.com'
PROJECT = 'oldx-staging'
LOCATION = 'asia-south1'
REPOSITORY = 'oldx-staging-images'
PARENT = f'projects/{PROJECT}/locations/{LOCATION}/repositories/{REPOSITORY}'
API_URL = f'https://artifactregistry.googleapis.com/v1/{PARENT}/attachments'
CHILDREN = {
    'mediator': ('oldx-c2-mediator-h2ah', '11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0'),
    'gateway': ('oldx-c2-gateway-h2ah', 'ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478'),
    'backend': ('oldx-c2-backend-h2ah', '86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea'),
    'reader': ('oldx-c2-kms-reader', 'd0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e'),
}
PAGE_SIZE = 50
MAX_PAGES_PER_ROLE = 3
MAX_ATTACHMENTS_PER_ROLE = PAGE_SIZE * MAX_PAGES_PER_ROLE
MAX_BODY = 1024 * 1024
TOKEN_MAX = 4096

class Stop(Exception):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def target_for(image, digest):
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', image) or not re.fullmatch('[a-f0-9]{64}', digest):
        raise Stop('FROZEN_IMAGE_TARGET_INVALID')
    return f'{PARENT}/packages/{image}/versions/sha256:{digest}'


def build_url(target, token=''):
    if target not in [target_for(*CHILDREN[r]) for r in CHILDREN]:
        raise Stop('UNAPPROVED_ATTACHMENT_TARGET')
    if not isinstance(token, str) or len(token) > TOKEN_MAX or any(ord(c) < 33 for c in token):
        raise Stop('PAGE_TOKEN_INVALID')
    query = {'filter': f'target="{target}"', 'pageSize': str(PAGE_SIZE)}
    if token:
        query['pageToken'] = token
    return API_URL + '?' + urllib.parse.urlencode(query)


def parse_page(data, target, already):
    if not 0 < len(data) <= MAX_BODY:
        raise Stop('ATTACHMENTS_BODY_SIZE')
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise Stop('ATTACHMENTS_JSON_INVALID') from exc
    if not isinstance(obj, dict):
        raise Stop('ATTACHMENTS_RESPONSE_NOT_OBJECT')
    items = obj.get('attachments', [])
    # Unlike OCI referrers, the Google API can omit a repeated field when empty.
    # An explicit JSON null is NOT treated as evidence of zero attachments.
    null_unknown = 'attachments' in obj and items is None
    if null_unknown:
        items = []
    if not isinstance(items, list) or len(items) > PAGE_SIZE:
        raise Stop('ATTACHMENTS_LIST_SHAPE_OR_SIZE')
    if not isinstance(already, set):
        raise Stop('ATTACHMENTS_SEEN_INVALID')
    counts = {'attestation_hints': 0, 'signature_hints': 0, 'other': 0}
    for item in items:
        if not isinstance(item, dict):
            raise Stop('ATTACHMENT_ITEM_NOT_OBJECT')
        name = item.get('name')
        actual_target = item.get('target')
        mime = item.get('type')
        if (not isinstance(name, str) or not name.startswith(PARENT+'/attachments/')
                or len(name) > 512 or name in already):
            raise Stop('ATTACHMENT_NAME_MISSING_OR_DUPLICATE')
        if actual_target != target:
            raise Stop('FILTERED_ATTACHMENT_TARGET_MISMATCH')
        if not isinstance(mime, str) or len(mime) > 256:
            raise Stop('ATTACHMENT_TYPE_INVALID')
        already.add(name)
        kind = mime.lower()
        if any(x in kind for x in ('in-toto', 'provenance', 'slsa', 'attest')):
            counts['attestation_hints'] += 1
        elif any(x in kind for x in ('sigstore', 'cosign', 'signature')):
            counts['signature_hints'] += 1
        else:
            counts['other'] += 1
    nxt = obj.get('nextPageToken', '')
    if not isinstance(nxt, str) or len(nxt) > TOKEN_MAX or any(ord(c) < 33 for c in nxt):
        raise Stop('NEXT_PAGE_TOKEN_INVALID')
    if null_unknown and nxt:
        raise Stop('NULL_ATTACHMENTS_WITH_PAGE_TOKEN')
    return len(items), counts, nxt, null_unknown


def check_markers():
    if os.geteuid() != 0 or os.environ.get('WSL_DISTRO_NAME') != 'OLDX-Ubuntu-24.04':
        raise Stop('ROOT_OWNER_WSL_REQUIRED')
    if 'microsoft' not in platform.release().lower():
        raise Stop('WSL_KERNEL_UNKNOWN')
    if not SDK.is_file() or not CONFIG.is_dir():
        raise Stop('PINNED_EXISTING_SDK_CONFIG_MISSING')
    for mark in (A2N, A2O, MARK):
        try:
            s = mark.lstat()
        except FileNotFoundError as exc:
            raise Stop('REQUIRED_CONSUMED_MARKER_MISSING') from exc
        if not (stat.S_ISREG(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o600):
            raise Stop('MARKER_OWNER_OR_MODE_UNTRUSTED')


def owner_token():
    env = dict(os.environ, HOME='/root', CLOUDSDK_CONFIG=str(CONFIG),
               CLOUDSDK_CORE_DISABLE_PROMPTS='1', CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='1')
    try:
        p = subprocess.run([str(SDK), '--project='+PROJECT, '--account='+OWNER,
                            'auth', 'print-access-token'], input=b'', stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env, timeout=45, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Stop('EXISTING_OWNER_AUTH_UNAVAILABLE') from exc
    if p.returncode != 0:
        raise Stop('EXISTING_OWNER_AUTH_FAILED')
    try:
        token = p.stdout.decode('ascii').strip()
    except UnicodeError as exc:
        raise Stop('EXISTING_OWNER_TOKEN_FORMAT') from exc
    if not 40 <= len(token) <= 8192 or any(c.isspace() for c in token):
        raise Stop('EXISTING_OWNER_TOKEN_FORMAT')
    return token


def get_metadata(url, bearer, opener):
    if not url.startswith(API_URL+'?'):
        raise Stop('REMOTE_URL_OUT_OF_SCOPE')
    req = urllib.request.Request(url, method='GET', headers={
        'Authorization': 'Bearer '+bearer,
        'Accept': 'application/json',
        'User-Agent': 'oldx-a2p-readonly/1.0',
    })
    try:
        with opener.open(req, timeout=30) as response:
            if response.status != 200:
                raise Stop('ATTACHMENTS_HTTP_UNEXPECTED')
            return response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        # Do not print private body or server exception text.
        raise Stop(f'ATTACHMENTS_HTTP_{exc.code}') from None
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise Stop('ATTACHMENTS_NETWORK_OR_TLS_STOP') from exc


def run():
    check_markers()
    bearer = owner_token()
    opener = urllib.request.build_opener(NoRedirect)
    complete = 0
    unknown = 0
    request_count = 0
    for role, (image, digest) in CHILDREN.items():
        target = target_for(image, digest)
        previous_tokens = set()
        seen = set()
        page_token = ''
        totals = {'attestation_hints': 0, 'signature_hints': 0, 'other': 0}
        for page in range(1, MAX_PAGES_PER_ROLE + 1):
            url = build_url(target, page_token)
            request_count += 1
            data = get_metadata(url, bearer, opener)
            n, kinds, next_token, null_unknown = parse_page(data, target, seen)
            for k, v in kinds.items():
                totals[k] += v
            if not next_token:
                if null_unknown:
                    unknown += 1
                    print(f'A2P_{role.upper()}_ATTACHMENTS_FIELD=NULL_UNKNOWN PAGES={page}', flush=True)
                else:
                    print(f'A2P_{role.upper()}_ATTACHMENTS={len(seen)} '
                          f'ATTESTATION_TYPE_HINTS={totals["attestation_hints"]} '
                          f'SIGNATURE_TYPE_HINTS={totals["signature_hints"]} '
                          f'OTHER_TYPES={totals["other"]} PAGES={page}', flush=True)
                complete += 1
                break
            if next_token == page_token or next_token in previous_tokens:
                raise Stop('PAGINATION_TOKEN_REPEATED')
            previous_tokens.add(next_token)
            page_token = next_token
        else:
            raise Stop('PAGINATION_BOUND_REACHED_NO_RETRY')
        if len(seen) > MAX_ATTACHMENTS_PER_ROLE:
            raise Stop('ATTACHMENTS_COUNT_CAP')
    print(f'A2P_READ_ROLES={complete} NULL_UNKNOWN_ROLES={unknown} GETS={request_count}')
    print('A2P_METADATA_ONLY_CRYPTOGRAPHIC_PROVENANCE=NOT_VERIFIED')
    print('A2P_ZERO_ATTACHMENTS_DOES_NOT_PROVE_NO_OTHER_SIGNATURE_CHANNEL')
    print('A2P_NO_BUILDS_NO_SCANS_NO_CLOUD_WRITES_PRODUCTION_OFF')


def main(args):
    if args != [APPROVAL]:
        print('DEFAULT_OFF_EXPLICIT_A2P_OWNER_APPROVAL_REQUIRED')
        return 2
    try:
        run()
        return 0
    except (Stop, ValueError, TypeError, UnicodeError) as exc:
        print('STOP_A2P_NO_AUTOMATIC_RETRY '+(str(exc) if isinstance(exc, Stop) else 'PRIVATE_PARSE_OR_INPUT_STOP'))
        print('A2P_SIGNATURE_PROVENANCE_UNKNOWN_SECURITY_HOLD_PRODUCTION_OFF')
        return 2

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
