#!/usr/bin/env python3
"""A2U: NEW one-shot SOURCE+Cloud Run service-name PREWRITE READ ONLY.

Downloads six immutable GitHub source files (by exact commit + Git blob SHA),
runs ONLY the 11 new A2T offline tests and non-deployable proposal; then,
with separately approved owner scope, performs at most four fixed GETs of
exact staging Cloud Run candidate service names. Never deploys or grants IAM.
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
import tempfile
from pathlib import Path
from urllib import error, request

FLAG='--owner-approve-a2u-four-off-prewrite-readonly-once'
ROOT=Path('/root')
MARK=ROOT/'.oldx-step05-a2u-four-off-prewrite-readonly-once-20261203'
A2R=ROOT/'.oldx-step05-a2r-deployer-four-sa-readonly-once-20261203'
SDK=ROOT/'oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud'
CONFIG=ROOT/'oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config'
OWNER='yasminparmar087@gmail.com'
PROJECT='oldx-staging'
REGION='asia-south1'
SOURCE_COMMIT='4d5862a79ece786e5bae0f5e82e0337b2c5c9f36'
REPO='yasminparmar087-ops/oldx-website'
FILES={
 'scripts/step05-a2t-source-only-private-off-smoke-proposal.py':'5d27c1fe253596c9561ed59d236e3df246f0f04b',
 'scripts/step05-a2t-source-only-private-off-smoke-proposal.test.py':'5bcce061af4eb4dec63f119912b786dbb862ec6a',
 'deployment/four-role/manifest.json':'cbfadb9c60f809c7d5e28a0522353a5523f1f15b',
 'deployment/four-role/a2j-four-immutable-images-pinned-proposal.json':'b5c606fbf7a65c88bf4e550d6d3dc2bc1e370fa9',
 'functions/staging-marketplace/four-role/bootstrap.mjs':'2916d16580c79b7b435cf28959878512ee6b932e',
 'functions/staging-marketplace/four-role/server.mjs':'2e875817e9af25c78d8de76dd02e6af5865f95a7',
}
MAX_BYTES=50000
ROLES=('mediator','gateway','backend','reader')
SERVICE_NAMES={
 'mediator':'oldx-c2-mediator-h2ah',
 'gateway':'oldx-c2-gateway-h2ah',
 'backend':'oldx-c2-backend-h2ah',
 'reader':'oldx-c2-kms-reader-h2ah',
}
BASE='https://run.googleapis.com/v2/projects/oldx-staging/locations/asia-south1/services/'

class Stop(Exception): pass
class NoRedirect(request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs): return None

def need(ok,reason):
 if not ok: raise Stop(reason)

def marker_check():
 need(os.geteuid()==0 and platform.system()=='Linux'
      and 'microsoft' in platform.release().lower()
      and os.environ.get('WSL_DISTRO_NAME')=='OLDX-Ubuntu-24.04',
      'OWNER_ROOT_WSL_REQUIRED')
 need(not MARK.exists() and not MARK.is_symlink(),'A2U_MARKER_ALREADY_CONSUMED')
 s=A2R.lstat()
 need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600,
      'A2R_CONSUMED_MARKER_UNTRUSTED')
 need('A2R_ONE_SHOT=CONSUMED' in A2R.read_text(encoding='utf-8'),
      'A2R_CONSUMED_RESULT_NOT_SEEN')

def blob_sha(data):
 return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def download_source(opener,folder):
 prefix=f'https://raw.githubusercontent.com/{REPO}/{SOURCE_COMMIT}/'
 for relative,expected in FILES.items():
  need(re.fullmatch(r'[A-Za-z0-9_./-]+',relative) and '..' not in relative,
       'SOURCE_PATH_INVALID')
  url=prefix+relative
  with opener.open(request.Request(url,method='GET'),timeout=30) as response:
   need(response.status==200,'GITHUB_HTTP_STOP')
   data=response.read(MAX_BYTES+1)
  need(0<len(data)<=MAX_BYTES and blob_sha(data)==expected,
       'PINNED_GIT_BLOB_MISMATCH')
  p=folder/relative
  p.parent.mkdir(parents=True,exist_ok=True)
  p.write_bytes(data)
  p.chmod(0o600)
 for relative in list(FILES)[:2]:
  compile((folder/relative).read_bytes(),relative,'exec')
 print('A2U_SIX_PINNED_GIT_BLOBS_AND_SYNTAX=PASS',flush=True)

def run_a2t_tests(folder):
 env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
 test=folder/'scripts/step05-a2t-source-only-private-off-smoke-proposal.test.py'
 generator=folder/'scripts/step05-a2t-source-only-private-off-smoke-proposal.py'
 try:
  p=subprocess.run([sys.executable,str(test)],input=b'',timeout=60,
                   env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                   check=False)
  need(p.returncode==0,'A2T_11_FOCUSED_OFFLINE_TESTS_STOP')
  # Test count from Python unittest, not fabricated from source.
  err=p.stderr.decode('utf-8','replace')
  need('Ran 11 tests' in err and '\nOK' in err,'A2T_TEST_RESULT_NOT_11_OK')
  g=subprocess.run([sys.executable,str(generator)],input=b'',timeout=20,
                   env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                   check=False)
  need(g.returncode==0 and 0<len(g.stdout)<65536,'A2T_PROPOSAL_GENERATOR_STOP')
  design=json.loads(g.stdout)
  need(design.get('executionAllowed') is False
       and design.get('productionAllowed') is False
       and design.get('hostedServiceCreated') is False
       and design.get('mode')=='SOURCE_ONLY_PLAN'
       and design.get('secretMountsDeferredForOFFOnly')==9
       and [v.get('role') for v in design.get('services',[])]==list(ROLES)
       and all(v.get('serviceNameCandidate')==SERVICE_NAMES[v['role']]
               and v.get('envMustExactlyBe')=={'OLDX_H2AH_ENABLED':'false'}
               and v.get('ingressMustBe')=='internal'
               for v in design['services']), 'A2T_NONDEPLOYABLE_PROPOSAL_MISMATCH')
 except (OSError,subprocess.TimeoutExpired,UnicodeError,ValueError) as e:
  raise Stop('A2T_LOCAL_TEST_OR_PARSE_STOP') from e
 print('A2U_11_NEW_A2T_OFFLINE_TESTS=PASS',flush=True)
 print('A2U_FOUR_OFF_SOURCE_PROPOSALS=PASS_NOT_DEPLOYABLE',flush=True)

def consume_once():
 fd=os.open(MARK,os.O_CREAT|os.O_EXCL|os.O_WRONLY|
            getattr(os,'O_NOFOLLOW',0),0o600)
 with os.fdopen(fd,'w',encoding='utf-8') as f:
  f.write('A2U_READONLY_ONE_SHOT=CONSUMED\nPROJECT=oldx-staging\nMAX_GET=4\n')
  f.flush();os.fsync(f.fileno())

def owner_token():
 need(SDK.is_file() and not SDK.is_symlink()
      and SDK.stat().st_uid==0 and os.access(SDK,os.X_OK)
      and CONFIG.is_dir() and not CONFIG.is_symlink(),
      'EXISTING_OWNER_SDK_OR_CONFIG_UNAVAILABLE')
 env=dict(os.environ,HOME='/root',CLOUDSDK_CONFIG=str(CONFIG),
          CLOUDSDK_CORE_DISABLE_PROMPTS='1',
          CLOUDSDK_CORE_DISABLE_USAGE_REPORTING='1')
 env.pop('CLOUDSDK_PYTHON',None)
 env.pop('GOOGLE_APPLICATION_CREDENTIALS',None)
 env.pop('CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE',None)
 try:
  p=subprocess.run([str(SDK),'--quiet','--project='+PROJECT,
                    '--account='+OWNER,'auth','print-access-token'],
                   stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE,timeout=45,env=env,check=False)
 except (OSError,subprocess.TimeoutExpired) as e:
  raise Stop('OWNER_SDK_AUTH_STOP') from e
 need(p.returncode==0,'OWNER_SDK_AUTH_STOP')
 try: token=p.stdout.decode('ascii').strip()
 except UnicodeError as e: raise Stop('TOKEN_ENCODING_STOP') from e
 need(bool(re.fullmatch(r'[A-Za-z0-9._~+/-]{40,8192}',token)),'TOKEN_SHAPE_STOP')
 return token

def one_read(role,token,opener):
 need(role in SERVICE_NAMES,'SERVICE_ROLE_NOT_ALLOWED')
 url=BASE+SERVICE_NAMES[role]
 req=request.Request(url,method='GET',headers={
  'Authorization':'Bearer '+token,'Accept':'application/json',
  'User-Agent':'Bajuto-A2U-four-service-prewrite-readonly/1'})
 try:
  with opener.open(req,timeout=30) as resp:
   # Any 200 means name occupied; do not mutate or override it.
   data=resp.read(65537)
   need(resp.status==200 and len(data)<=65536,'SERVICE_GET_SCHEMA_STOP')
   return 'EXISTS_STOP'
 except error.HTTPError as e:
  code=e.code
  e.close()
  if code==404: return 'NOT_FOUND_OR_NOT_VISIBLE'
  raise Stop('CLOUDRUN_GET_HTTP_'+str(code)) from None
 except (error.URLError,TimeoutError,OSError) as e:
  raise Stop('CLOUDRUN_NETWORK_OR_TIMEOUT_STOP') from e

def main(argv):
 if argv!=[FLAG]:
  print('A2U_DEFAULT_OFF_EXACT_READONLY_SCOPE_REQUIRED')
  return 2
 try:
  marker_check()
  opener=request.build_opener(NoRedirect(),
            request.HTTPSHandler(context=ssl.create_default_context()))
  with tempfile.TemporaryDirectory(prefix='a2u-src-',dir='/root') as tmp:
   download_source(opener,Path(tmp))
   run_a2t_tests(Path(tmp))
  marker_check()
  consume_once()
  print('A2U_PREWRITE_ONE_SHOT_MARKER=CONSUMED',flush=True)
  token=owner_token()
  for role in ROLES:
   state=one_read(role,token,opener)
   print('A2U_'+role.upper()+'_NAME='+state,flush=True)
   need(state=='NOT_FOUND_OR_NOT_VISIBLE','SERVICE_NAME_ALREADY_EXISTS_STOP')
  print('A2U_READONLY_SERVICE_NAME_GETS=4',flush=True)
  print('A2U_404_DOES_NOT_PROVE_ABSENCE_CREATE_ONLY_POST_REQUIRED')
  print('A2U_NO_CLOUD_WRITES_NO_DEPLOY_NO_IAM_PRODUCTION_OFF')
  print('A2U_RESULT=READONLY_PREWRITE_COMPLETE_WITH_LIMITS')
  return 0
 except (Stop,FileNotFoundError,PermissionError,ValueError,KeyError,
         TypeError,UnicodeError) as e:
  print('STOP_A2U_NO_AUTOMATIC_RETRY_'+
        (str(e) if isinstance(e,Stop) else 'PRIVATE_INPUT_OR_ENV_STOP'))
  print('A2U_HOSTED_SECURITY_PROVENANCE_HOLD_PRODUCTION_OFF')
  return 2

if __name__=='__main__':sys.exit(main(sys.argv[1:]))
