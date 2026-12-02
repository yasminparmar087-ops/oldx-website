#!/usr/bin/env python3
"""A2O: one separately-approved read-only Mediator OCI referrers shape probe.

This is not an A2N retry: A2N marker stays consumed. Default OFF.
Outputs only response schema/type/count, never raw registry JSON or credentials.
"""
import json
import os
import platform
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

APPROVAL = '--owner-approve-a2o-one-mediator-shape-readonly'
OLD_MARK = Path('/root/.oldx-step05-a2n-four-referrers-readonly-once-20261202')
NEW_MARK = Path('/root/.oldx-step05-a2o-mediator-shape-once-20261202')
SDK = Path('/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud')
CONFIG = Path('/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config')
ACCOUNT = 'yasminparmar087@gmail.com'
PROJECT = 'oldx-staging'
URL = ('https://asia-south1-docker.pkg.dev/v2/oldx-staging/oldx-staging-images/'
       'oldx-c2-mediator-h2ah/referrers/sha256:'
       '11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0')
INDEX = 'application/vnd.oci.image.index.v1+json'
MAX_BODY = 1024 * 1024

class Stop(Exception):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def inspect_shape(raw):
    if not 0 < len(raw) <= MAX_BODY:
        raise Stop('RESPONSE_SIZE_UNEXPECTED')
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise Stop('JSON_PARSE_UNEXPECTED') from exc
    if not isinstance(doc, dict):
        raise Stop('TOP_LEVEL_NOT_OBJECT')
    schema = doc.get('schemaVersion') == 2
    media = doc.get('mediaType') == INDEX
    exists = 'manifests' in doc
    val = doc.get('manifests')
    if not exists:
        shape = 'MISSING'
    elif val is None:
        shape = 'NULL'
    elif isinstance(val, list):
        shape = 'LIST'
    elif isinstance(val, dict):
        shape = 'OBJECT'
    elif isinstance(val, str):
        shape = 'STRING'
    else:
        shape = 'OTHER'
    count = str(len(val)) if isinstance(val, list) and len(val) <= 200 else ('GT_200' if isinstance(val, list) else 'NOT_APPLICABLE')
    return {'schema_version_2': schema, 'oci_index_media': media,
            'manifests_shape': shape, 'manifest_count': count}


def read_one():
    if os.geteuid() != 0 or os.environ.get('WSL_DISTRO_NAME') != 'OLDX-Ubuntu-24.04':
        raise Stop('OWNER_ROOT_WSL_REQUIRED')
    if 'microsoft' not in platform.release().lower():
        raise Stop('WSL_KERNEL_UNVERIFIED')
    if not SDK.is_file() or not CONFIG.is_dir():
        raise Stop('EXISTING_NATIVE_SDK_OR_CONFIG_ABSENT')
    for marker in (OLD_MARK, NEW_MARK):
        import stat
        st = marker.lstat()
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600):
            raise Stop('EXPECTED_ROOT_PRIVATE_MARKER_ABSENT_OR_UNTRUSTED')
    env = dict(os.environ, HOME='/root', CLOUDSDK_CONFIG=str(CONFIG),
               CLOUDSDK_CORE_DISABLE_PROMPTS='1', CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='1')
    try:
        result = subprocess.run([str(SDK), '--project='+PROJECT, '--account='+ACCOUNT,
                                 'auth', 'print-access-token'], input=b'',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=45, check=False, env=env)
        if result.returncode != 0:
            raise Stop('EXISTING_AUTH_FAILED')
        token = result.stdout.decode('ascii').strip()
        if not 40 <= len(token) <= 8192 or any(x in token for x in ('\r', '\n', ' ')):
            raise Stop('AUTH_FORMAT_INVALID')
        request = urllib.request.Request(URL, method='GET', headers={
            'Authorization': 'Bearer '+token, 'Accept': INDEX,
            'User-Agent': 'oldx-a2o-shape-only/1.0'})
        with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
            if response.status != 200:
                raise Stop('UNEXPECTED_HTTP_STATUS')
            return inspect_shape(response.read(MAX_BODY+1))
    except urllib.error.HTTPError as exc:
        raise Stop('HTTP_'+str(exc.code)+'_NO_RAW_RESPONSE') from None
    except (OSError, TimeoutError, subprocess.TimeoutExpired, urllib.error.URLError) as exc:
        raise Stop('AUTH_OR_NETWORK_UNAVAILABLE') from exc


def main(args):
    if args != [APPROVAL]:
        print('DEFAULT_OFF_NEW_DISTINCT_A2O_OWNER_APPROVAL_REQUIRED')
        return 2
    try:
        info = read_one()
        for key, value in info.items():
            print('A2O_'+key.upper()+'='+str(value))
        print('A2O_ONE_MEDIATOR_HTTP_READ=COMPLETE_SHAPE_ONLY')
        print('A2O_SIGNATURE_AND_BUILD_PROVENANCE=UNVERIFIED')
        print('A2O_NO_WRITES_NO_SCANS_NO_DOCKER_PRODUCTION_OFF')
        return 0
    except (Stop, ValueError, UnicodeError) as exc:
        print('STOP_A2O_NO_AUTOMATIC_RETRY '+(str(exc) if isinstance(exc, Stop) else 'LOCAL_PARSE_ERROR'))
        print('A2O_PROVENANCE_UNKNOWN_PRODUCTION_OFF')
        return 2

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
