#!/usr/bin/env python3
"""A2V: EXACT ONE Cloud Run v2 create(validateOnly=true) for private OFF Mediator.

Default OFF. Google documents validateOnly as NO PERSISTENCE. This runner does
not create/update a service, poll operations, alter IAM, read secrets, or repeat
A2U/A2R. No automatic retry; the marker is consumed before the validation call.
"""
from __future__ import annotations
import hashlib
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

FLAG = '--owner-approve-a2v-mediator-validateonly-once'
OWNER = 'yasminparmar087@gmail.com'
PROJECT = 'oldx-staging'
REGION = 'asia-south1'
SERVICE = 'oldx-c2-mediator-h2ah'
SA = 'oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com'
IMAGE = ('asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'
         'oldx-c2-mediator-h2ah@sha256:'
         '11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0')
VPC = 'oldx-c2-staging-private-vpc'
SUBNET = 'oldx-c2-staging-asia-south1'
SDK = Path('/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud')
CONFIG = Path('/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config')
A2U_MARK = Path('/root/.oldx-step05-a2u-four-off-prewrite-readonly-once-20261203')
A2V_MARK = Path('/root/.oldx-step05-a2v-mediator-validateonly-once-20261203')
URL = ('https://run.googleapis.com/v2/projects/oldx-staging/'
       'locations/asia-south1/services?serviceId=oldx-c2-mediator-h2ah&validateOnly=true')
MAX_RESPONSE = 65536

class Stop(Exception):
    pass

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def need(ok, code):
    if not ok:
        raise Stop(code)

def body():
    """Exact Cloud Run v2 Service JSON for validation only (no secrets)."""
    return {
        'description': 'Bajuto staging private OFF-only source validation, not production',
        'ingress': 'INGRESS_TRAFFIC_INTERNAL_ONLY',
        'invokerIamDisabled': False,
        'scaling': {'minInstanceCount': 0, 'maxInstanceCount': 1},
        'template': {
            'serviceAccount': SA,
            'timeout': '15s',
            'maxInstanceRequestConcurrency': 1,
            'vpcAccess': {
                'egress': 'ALL_TRAFFIC',
                'networkInterfaces': [{'network': VPC, 'subnetwork': SUBNET}]
            },
            'containers': [{
                'image': IMAGE,
                'command': ['/nodejs/bin/node'],
                'args': ['functions/staging-marketplace/four-role/mediator.mjs'],
                'ports': [{'containerPort': 8080}],
                'env': [{'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}],
                'resources': {'limits': {'cpu': '1', 'memory': '512Mi'}},
                'startupProbe': {'httpGet': {'path': '/healthz', 'port': 8080}}
            }]
        }
    }

def validate_payload(payload):
    # Reject any unreviewed shape or mutability; never copy UNKNOWN_* source manifest.
    need(isinstance(payload, dict) and set(payload)==
         {'description','ingress','invokerIamDisabled','scaling','template'},
         'SERVICE_BODY_KEYS_STOP')
    t = payload['template']
    need(payload['ingress']=='INGRESS_TRAFFIC_INTERNAL_ONLY' and
         payload['invokerIamDisabled'] is False and
         payload['scaling']=={'minInstanceCount':0,'maxInstanceCount':1},
         'PUBLIC_OR_SCALING_STOP')
    need(set(t)=={'serviceAccount','timeout','maxInstanceRequestConcurrency','vpcAccess','containers'}
         and t['serviceAccount']==SA and t['timeout']=='15s'
         and t['maxInstanceRequestConcurrency']==1
         and t['vpcAccess']=={'egress':'ALL_TRAFFIC','networkInterfaces':[
             {'network':VPC,'subnetwork':SUBNET}]},
         'IDENTITY_OR_EGRESS_STOP')
    cs=t['containers']
    need(isinstance(cs,list) and len(cs)==1, 'CONTAINER_COUNT_STOP')
    c=cs[0]
    need(set(c)=={'image','command','args','ports','env','resources','startupProbe'}
         and c['image']==IMAGE
         and c['command']==['/nodejs/bin/node']
         and c['args']==['functions/staging-marketplace/four-role/mediator.mjs']
         and c['ports']==[{'containerPort':8080}]
         and c['env']==[{'name':'OLDX_H2AH_ENABLED','value':'false'}]
         and c['resources']=={'limits':{'cpu':'1','memory':'512Mi'}}
         and c['startupProbe']=={'httpGet':{'path':'/healthz','port':8080}},
         'IMAGE_OR_OFF_STARTUP_STOP')
    raw=json.dumps(payload,separators=(',',':'),sort_keys=True).encode('utf-8')
    need(len(raw)<16384 and all(bad not in raw for bad in
         (b'UNKNOWN_',b'"volumes"',b'"volumeMounts"',b'"secret"',b'"latest"',
          b'"allUsers"',b'"allAuthenticatedUsers"',b'"true"')),
         'UNSAFE_SECRET_OR_MUTABLE_VALUE_STOP')
    return raw

def marker_preflight():
    need(os.geteuid()==0 and platform.system()=='Linux'
         and 'microsoft' in platform.release().lower()
         and os.environ.get('WSL_DISTRO_NAME')=='OLDX-Ubuntu-24.04',
         'OWNER_ROOT_WSL_REQUIRED')
    need(not A2V_MARK.exists() and not A2V_MARK.is_symlink(),
         'A2V_MARKER_ALREADY_CONSUMED')
    try:
        s=A2U_MARK.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and
             stat.S_IMODE(s.st_mode)==0o600,'A2U_MARKER_UNTRUSTED')
        need('A2U_READONLY_ONE_SHOT=CONSUMED' in A2U_MARK.read_text(encoding='utf-8'),
             'A2U_REQUIRED_MARKER_CONTENT_STOP')
    except FileNotFoundError as exc:
        raise Stop('A2U_CONSUMED_MARKER_MISSING') from exc
    need(SDK.is_file() and not SDK.is_symlink()
         and SDK.stat().st_uid==0 and os.access(SDK,os.X_OK)
         and CONFIG.is_dir() and not CONFIG.is_symlink(),
         'EXISTING_OWNER_SDK_CONFIG_UNAVAILABLE')

def token_from_existing_owner():
    env=dict(os.environ,HOME='/root',CLOUDSDK_CONFIG=str(CONFIG),
             CLOUDSDK_CORE_DISABLE_PROMPTS='1',
             CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='1')
    for key in ('CLOUDSDK_PYTHON','GOOGLE_APPLICATION_CREDENTIALS',
                'CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE'):
        env.pop(key,None)
    try:
        p=subprocess.run([str(SDK),'--quiet','--project='+PROJECT,
                         '--account='+OWNER,'auth','print-access-token'],
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,timeout=45,env=env,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise Stop('OWNER_TOKEN_SDK_STOP') from exc
    need(p.returncode==0,'OWNER_TOKEN_SDK_STOP')
    try:
        token=p.stdout.decode('ascii').strip()
    except UnicodeError as exc:
        raise Stop('OWNER_TOKEN_ENCODING_STOP') from exc
    need(bool(re.fullmatch(r'[A-Za-z0-9._~+/-]{40,8192}',token)),
         'OWNER_TOKEN_FORMAT_STOP')
    return token

def consume_once():
    fd=os.open(A2V_MARK,os.O_CREAT|os.O_EXCL|os.O_WRONLY|
               getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f:
        f.write('A2V_VALIDATEONLY_ONE_SHOT=CONSUMED\nSERVICE='+SERVICE+
                '\nVALIDATEONLY=true\nREQUESTS_MAX=1\n')
        f.flush()
        os.fsync(f.fileno())

def validate_once(raw,token,opener):
    need(URL==('https://run.googleapis.com/v2/projects/oldx-staging/'
               'locations/asia-south1/services?serviceId=oldx-c2-mediator-h2ah&validateOnly=true'),
         'VALIDATEONLY_URL_SCOPE_STOP')
    req=request.Request(URL,method='POST',data=raw,headers={
        'Authorization':'Bearer '+token,'Content-Type':'application/json',
        'Accept':'application/json','User-Agent':'Bajuto-A2V-mediator-validateonly/1'})
    try:
        with opener.open(req,timeout=45) as resp:
            need(resp.status in (200,201),'VALIDATEONLY_RESPONSE_HTTP_STOP')
            data=resp.read(MAX_RESPONSE+1)
    except error.HTTPError as exc:
        code=exc.code;exc.close()
        raise Stop('VALIDATEONLY_HTTP_'+str(code)) from None
    except (error.URLError,TimeoutError,OSError) as exc:
        raise Stop('VALIDATEONLY_NETWORK_OR_TIMEOUT_STOP') from exc
    need(0<len(data)<=MAX_RESPONSE,'VALIDATEONLY_RESPONSE_SIZE_STOP')
    try:
        obj=json.loads(data)
    except (ValueError,UnicodeError) as exc:
        raise Stop('VALIDATEONLY_RESPONSE_JSON_STOP') from exc
    need(isinstance(obj,dict) and isinstance(obj.get('name'),str)
         and obj['name'].startswith('projects/oldx-staging/locations/asia-south1/operations/'),
         'VALIDATEONLY_OPERATION_SHAPE_STOP')
    need('error' not in obj,'VALIDATEONLY_OPERATION_ERROR_STOP')
    return 'DONE_NO_ERROR' if obj.get('done') is True else 'ACCEPTED_OPERATION_NOT_POLLED'

def main(argv):
    if argv!=[FLAG]:
        print('A2V_DEFAULT_OFF_EXACT_ONE_VALIDATEONLY_APPROVAL_REQUIRED')
        return 2
    try:
        marker_preflight()
        raw=validate_payload(body())
        print('A2V_SINGLE_MEDIATOR_PRIVATE_OFF_BODY=LOCAL_PASS',flush=True)
        print('A2V_BODY_SHA256='+hashlib.sha256(raw).hexdigest(),flush=True)
        # Marker is consumed BEFORE token or Cloud API; no automatic retry.
        consume_once()
        print('A2V_VALIDATEONLY_ONE_SHOT_MARKER=CONSUMED',flush=True)
        token=token_from_existing_owner()
        opener=request.build_opener(
            request.HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
        status=validate_once(raw,token,opener)
        print('A2V_VALIDATEONLY_OPERATION='+status)
        print('A2V_REQUESTS=1 SERVICE_CREATED=NO IAM_CHANGED=NO')
        print('A2V_NO_HOSTED_HEALTH_PROOF_NO_VULNERABILITY_OR_PROVENANCE_WAIVER')
        print('A2V_PRODUCTION_OFF_PRODUCT_OFF')
        return 0
    except (Stop,ValueError,KeyError,TypeError,OSError,UnicodeError) as exc:
        code=str(exc) if isinstance(exc,Stop) else 'PRIVATE_INPUT_OR_ENV_STOP'
        print('STOP_A2V_NO_AUTO_RETRY_'+code)
        print('A2V_HOSTED_AND_RELEASE_HOLD_PRODUCTION_OFF')
        return 2

if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
