#!/usr/bin/env python3
"""Step05 A2R: one exact owner-scoped permission probe for four existing SAs.

SOURCE-ONLY until separately approved owner execution. Default OFF, WSL-root
one-shot marker, exactly five fixed POST testIamPermissions queries (read-only).
No policy GET sweeps, grants, resource changes, IAM troubleshooting side effects.
The result is a caller permission projection, not full deploy/deny-policy GO.
"""
from __future__ import annotations
import json
import os
import platform
import re
import ssl
import stat
import subprocess
import sys
from pathlib import Path
from urllib import error, request

FLAG = '--owner-approve-a2r-deployer-four-sa-permissions-readonly-once'
PROJECT = 'oldx-staging'
OWNER = 'yasminparmar087@gmail.com'
SDK_ROOT = Path('/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk')
CLI = SDK_ROOT / 'bin/gcloud'
PY = SDK_ROOT / 'platform/bundledpythonunix/bin/python3'
CONFIG = Path('/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config')
MARK = Path('/root/.oldx-step05-a2r-deployer-four-sa-readonly-once-20261203')
PRIOR = (
 Path('/root/.oldx-step05-a2n-four-referrers-readonly-once-20261202'),
 Path('/root/.oldx-step05-a2o-mediator-shape-once-20261202'),
 Path('/root/.oldx-step05-a2p-four-attachments-readonly-once-20261202'),
)
SAS = {
 'mediator': 'oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com',
 'gateway': 'oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com',
 'backend': 'oldx-c2-product-backend@oldx-staging.iam.gserviceaccount.com',
 'reader': 'oldx-c2-kms-reader@oldx-staging.iam.gserviceaccount.com',
}
PROJECT_URL = 'https://cloudresourcemanager.googleapis.com/v1/projects/oldx-staging:testIamPermissions'
SA_URLS = {role: 'https://iam.googleapis.com/v1/projects/-/serviceAccounts/' + sa + ':testIamPermissions'
           for role, sa in SAS.items()}
# 'update' is only a project-level hint; effective existing-service update is NOT checked.
PROJECT_PERMS = ('run.services.create', 'run.services.update')
SA_PERMS = ('iam.serviceAccounts.actAs',)
ALLOWED = {PROJECT_URL: PROJECT_PERMS, **{u: SA_PERMS for u in SA_URLS.values()}}
MAX_BODY = 65536

class Stop(Exception):
    pass

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def need(ok, code):
    if not ok:
        raise Stop(code)


def trusted_file(path):
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o600,
         'PRIOR_MARKER_UNTRUSTED')


def preflight():
    need(os.geteuid() == 0 and platform.system() == 'Linux'
         and 'microsoft' in platform.release().lower()
         and os.environ.get('WSL_DISTRO_NAME') == 'OLDX-Ubuntu-24.04',
         'OWNER_ROOT_WSL_REQUIRED')
    need(len(SAS) == 4 and len(set(SAS.values())) == 4 and len(ALLOWED) == 5,
         'SCOPE_IDENTITY_MISMATCH')
    for p in PRIOR:
        try:
            trusted_file(p)
        except FileNotFoundError as e:
            raise Stop('PRIOR_CONSUMED_MARKER_MISSING') from e
    need(not MARK.exists() and not MARK.is_symlink(), 'A2R_ALREADY_CONSUMED')
    need(SDK_ROOT.is_dir() and not SDK_ROOT.is_symlink() and CLI.is_file()
         and not CLI.is_symlink() and CLI.stat().st_uid == 0
         and os.access(CLI, os.X_OK) and CONFIG.is_dir() and not CONFIG.is_symlink(),
         'PINNED_OWNER_SDK_MISSING')
    need(PY.is_file() and not PY.is_symlink() and PY.stat().st_uid == 0
         and os.access(PY, os.X_OK), 'PINNED_OWNER_PYTHON_MISSING')


def consume_once():
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(MARK, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write('A2R_ONE_SHOT=CONSUMED\nPROJECT=oldx-staging\nREMOTE_MAX=5\n')
        f.flush()
        os.fsync(f.fileno())
    # This marker is never deleted on a partial failure.


def sdk_env():
    env = dict(os.environ)
    env.update(HOME='/root', CLOUDSDK_CONFIG=str(CONFIG), CLOUDSDK_PYTHON=str(PY),
               CLOUDSDK_CORE_DISABLE_PROMPTS='1',
               CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='1',
               CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK='1',
               CLOUDSDK_CORE_CHECK_GCE_METADATA='false')
    env.pop('GOOGLE_APPLICATION_CREDENTIALS', None)
    env.pop('CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE', None)
    return env


def sdk_call(args, timeout=30):
    try:
        p = subprocess.run([str(CLI), *args], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=sdk_env(), timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Stop('NATIVE_SDK_EXECUTION_STOP') from exc
    need(p.returncode == 0 and len(p.stdout) < 16384, 'NATIVE_SDK_RESULT_STOP')
    try:
        return p.stdout.decode('ascii').strip()
    except UnicodeError as exc:
        raise Stop('NATIVE_SDK_ENCODING_STOP') from exc


def owner_token():
    active = sdk_call(['auth','list','--filter=status:ACTIVE','--format=value(account)'])
    need(active == OWNER, 'DEPLOYER_NOT_EXPECTED_OWNER')
    project = sdk_call(['config','get-value','project'])
    need(project == PROJECT, 'WRONG_PROJECT_STOP')
    token = sdk_call(['--quiet','--account='+OWNER,'auth','print-access-token'], timeout=45)
    need(bool(re.fullmatch(r'[A-Za-z0-9._~+/-]{40,8192}',token)), 'TOKEN_FORMAT_STOP')
    return token


def parse_permissions(data, asked):
    need(0 < len(data) <= MAX_BODY, 'IAM_RESPONSE_SIZE_STOP')
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise Stop('IAM_RESPONSE_JSON_STOP') from exc
    need(isinstance(obj, dict), 'IAM_RESPONSE_SHAPE_STOP')
    returned = obj.get('permissions', [])
    # Google's protobuf JSON can omit an empty repeated field.
    need(isinstance(returned, list) and len(returned) <= len(asked)
         and all(isinstance(x, str) for x in returned), 'IAM_PERMISSIONS_LIST_STOP')
    need(len(returned) == len(set(returned))
         and set(returned).issubset(set(asked)), 'IAM_UNREQUESTED_PERMISSION_STOP')
    return set(returned)


def permission_test(url, token, opener):
    need(url in ALLOWED and len(ALLOWED) == 5, 'REMOTE_URL_OR_SCOPE_STOP')
    body = json.dumps({'permissions': ALLOWED[url]}, separators=(',', ':')).encode('utf-8')
    req = request.Request(url, method='POST', data=body, headers={
        'Authorization': 'Bearer '+token, 'Content-Type': 'application/json',
        'Accept': 'application/json', 'User-Agent': 'Bajuto-A2R-permissions-readonly/1'})
    try:
        with opener.open(req, timeout=30) as resp:
            need(resp.status == 200, 'IAM_TEST_HTTP_NON200_STOP')
            raw = resp.read(MAX_BODY+1)
    except error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise Stop('IAM_TEST_HTTP_'+str(code)) from None
    except (error.URLError, TimeoutError, OSError) as exc:
        raise Stop('IAM_TEST_NETWORK_OR_TIMEOUT_STOP') from exc
    return parse_permissions(raw, ALLOWED[url])


def probe(token):
    opener = request.build_opener(request.ProxyHandler({}),
                                  request.HTTPSHandler(context=ssl.create_default_context()),
                                  NoRedirect())
    results = {}
    project = permission_test(PROJECT_URL, token, opener)
    results['CLOUD_RUN_CREATE'] = 'RETURNED' if 'run.services.create' in project else 'NOT_RETURNED'
    results['CLOUD_RUN_UPDATE_PROJECT_HINT'] = ('RETURNED' if 'run.services.update' in project
                                                 else 'NOT_RETURNED')
    print('A2R_CLOUD_RUN_CREATE='+results['CLOUD_RUN_CREATE'], flush=True)
    print('A2R_CLOUD_RUN_UPDATE_PROJECT_HINT='+results['CLOUD_RUN_UPDATE_PROJECT_HINT'], flush=True)
    for role, url in SA_URLS.items():
        granted = permission_test(url, token, opener)
        status = 'RETURNED' if 'iam.serviceAccounts.actAs' in granted else 'NOT_RETURNED'
        results[role] = status
        print('A2R_'+role.upper()+'_ACTAS='+status, flush=True)
    print('A2R_CALLER=EXACT_EXISTING_OWNER_ACCOUNT')
    print('A2R_PERMISSION_TESTS=5')
    print('A2R_PROJECT_UPDATE_RESULT_IS_NOT_EXISTING_SERVICE_EFFECTIVE_PERMISSION')
    print('A2R_IAM_DENY_PAB_CONDITIONS_NOT_INDEPENDENTLY_AUDITED')
    print('A2R_NO_IAM_OR_CLOUD_RESOURCE_WRITES_PRODUCTION_OFF')
    result = all(results[k] == 'RETURNED' for k in ('CLOUD_RUN_CREATE', *SAS))
    print('A2R_RESULT='+('PERMISSION_PROJECTION_RETURNED_WITH_LIMITS' if result
                         else 'PERMISSIONS_NOT_ALL_RETURNED_HOLD'))
    return 0 if result else 2


def main(args):
    if args != [FLAG]:
        print('A2R_DEFAULT_OFF_EXACT_OWNER_APPROVAL_REQUIRED')
        return 2
    try:
        preflight()
        consume_once()  # before auth/local token, or any IAM API; never rewind
        print('A2R_ONE_SHOT_MARKER=CONSUMED', flush=True)
        return probe(owner_token())
    except (Stop, ValueError, TypeError, UnicodeError) as exc:
        code = str(exc) if isinstance(exc, Stop) else 'PRIVATE_INPUT_OR_PARSE_STOP'
        print('STOP_A2R_NO_AUTO_RETRY_'+code)
        print('A2R_PROVENANCE_AND_HOSTED=HOLD PRODUCTION=OFF')
        return 2

if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
