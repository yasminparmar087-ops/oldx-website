#!/usr/bin/env python3
"""A2W: ONE separately approved staging-only private OFF Mediator create-only POST.

No PATCH/upsert, no public IAM, no enablement, no secret mounts, no retry.
Imports the FROZEN, hash-verified A2V payload source alongside this file.
Stores returned operation ID locally; never assumes acceptance means READY.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path
from urllib import error, request
import ssl

FLAG = '--owner-approve-a2w-one-private-off-mediator-create-once'
A2V_FILE = Path(__file__).with_name('step05-a2v-mediator-validateonly-once.py')
A2U_MARK = Path('/root/.oldx-step05-a2u-four-off-prewrite-readonly-once-20261203')
A2V_MARK = Path('/root/.oldx-step05-a2v-mediator-validateonly-once-20261203')
A2W_MARK = Path('/root/.oldx-step05-a2w-first-private-off-mediator-create-once-20261203')
RECEIPT = Path('/root/.oldx-step05-a2w-first-private-off-mediator-operation-20261203.json')
BODY_SHA = 'cf6681c1d0ab5600a572b540b4b90e838283168717b9494a73e1ac9b0991cab98'
POST_URL = ('https://run.googleapis.com/v2/projects/oldx-staging/locations/'
            'asia-south1/services?serviceId=oldx-c2-mediator-h2ah')
OP_RE = re.compile(r'^projects/oldx-staging/locations/asia-south1/operations/[A-Za-z0-9._~-]+$')
MAX_RESPONSE = 65536

class Stop(Exception): pass

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def need(ok,reason):
    if not ok: raise Stop(reason)

def load_a2v():
    need(A2V_FILE.is_file() and not A2V_FILE.is_symlink(), 'FROZEN_A2V_MISSING')
    spec=importlib.util.spec_from_file_location('oldx_a2v_frozen',A2V_FILE)
    need(spec is not None and spec.loader is not None,'A2V_IMPORT_UNAVAILABLE')
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    need(obj.PROJECT=='oldx-staging' and obj.REGION=='asia-south1' and
         obj.SERVICE=='oldx-c2-mediator-h2ah' and
         obj.SA=='oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com' and
         obj.URL==POST_URL+'&validateOnly=true','A2V_IMMUTABLE_SCOPE_MISMATCH')
    raw=obj.validate_payload(obj.body())
    need(hashlib.sha256(raw).hexdigest()==BODY_SHA and len(raw)<16384,
         'FROZEN_A2V_BODY_HASH_MISMATCH')
    # The *only* difference from the already validated candidate is query mode.
    need('validateOnly' not in POST_URL and '?' in POST_URL and
         POST_URL.endswith('serviceId=oldx-c2-mediator-h2ah'),
         'CREATE_ONLY_URL_MISMATCH')
    return obj,raw

def preflight():
    need(os.geteuid()==0 and platform.system()=='Linux' and
         'microsoft' in platform.release().lower() and
         os.environ.get('WSL_DISTRO_NAME')=='OLDX-Ubuntu-24.04',
         'OWNER_ROOT_WSL_REQUIRED')
    need(not A2W_MARK.exists() and not A2W_MARK.is_symlink() and
         not RECEIPT.exists() and not RECEIPT.is_symlink(),
         'A2W_ALREADY_ATTEMPTED_OR_RECEIPT_EXISTS')
    for path, expected in (
        (A2U_MARK,'A2U_READONLY_ONE_SHOT=CONSUMED'),
        (A2V_MARK,'A2V_VALIDATEONLY_ONE_SHOT=CONSUMED'),
    ):
        try: st=path.lstat()
        except FileNotFoundError as exc: raise Stop('PRIOR_ONE_SHOT_MARKER_MISSING') from exc
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and
             stat.S_IMODE(st.st_mode)==0o600 and
             expected in path.read_text(encoding='utf-8'),
             'PRIOR_MARKER_NOT_TRUSTED')
    need(POST_URL.startswith('https://run.googleapis.com/v2/'),
         'CLOUD_RUN_HOST_SCOPE_STOP')

def consume_once():
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0)
    fd=os.open(A2W_MARK,flags,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f:
        f.write('A2W_CREATE_ONLY_ONE_SHOT=CONSUMED\n'
                'PROJECT=oldx-staging\nREGION=asia-south1\n'
                'SERVICE=oldx-c2-mediator-h2ah\nPOSTS_MAX=1\n'
                'PRODUCTION=OFF\n')
        f.flush();os.fsync(f.fileno())

def operation_response(raw):
    need(0<len(raw)<=MAX_RESPONSE,'CREATE_OPERATION_SIZE_STOP')
    try: obj=json.loads(raw)
    except (UnicodeError,ValueError) as exc:raise Stop('CREATE_OPERATION_JSON_STOP') from exc
    need(isinstance(obj,dict) and isinstance(obj.get('name'),str) and
         bool(OP_RE.fullmatch(obj['name'])),'CREATE_OPERATION_NAME_STOP')
    if obj.get('error') is not None:
        raise Stop('CREATE_OPERATION_IMMEDIATE_ERROR_STOP')
    done=obj.get('done') is True
    return {'operation':obj['name'],'done':done,
            'result':'OPERATION_DONE_NO_IMMEDIATE_ERROR' if done else 'OPERATION_ACCEPTED_PENDING',
            'service':'oldx-c2-mediator-h2ah','production':False}

def persist_receipt(receipt):
    # No tokens or raw HTTP body. Uniquely created root-only receipt, never overwritten.
    data=(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n').encode('utf-8')
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0)
    fd=os.open(RECEIPT,flags,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def create_once(raw,token,opener):
    req=request.Request(POST_URL,method='POST',data=raw,headers={
        'Authorization':'Bearer '+token,'Content-Type':'application/json',
        'Accept':'application/json',
        'User-Agent':'Bajuto-Step05-A2W-one-private-OFF-create-only/1'})
    try:
        with opener.open(req,timeout=45) as resp:
            need(resp.status in (200,201),'CREATE_RESPONSE_HTTP_STOP')
            body=resp.read(MAX_RESPONSE+1)
    except error.HTTPError as exc:
        code=exc.code;exc.close()
        raise Stop('CREATE_ONLY_HTTP_'+str(code)+'_NO_RETRY') from None
    except (error.URLError,TimeoutError,OSError) as exc:
        raise Stop('CREATE_ONLY_NETWORK_OR_TIMEOUT_UNKNOWN_NO_RETRY') from exc
    rec=operation_response(body)
    persist_receipt(rec)
    return rec

def main(argv):
    if argv!=[FLAG]:
        print('A2W_DEFAULT_OFF_EXACT_OWNER_CREATE_APPROVAL_FLAG_REQUIRED')
        return 2
    try:
        preflight()
        frozen,raw=load_a2v()
        print('A2W_FROZEN_MEDIATOR_PRIVATE_OFF_BODY_SHA256='+BODY_SHA,flush=True)
        print('A2W_ONE_CREATE_ONLY_POST_PREPARED_NO_UPSERT',flush=True)
        consume_once()
        print('A2W_CREATE_ONE_SHOT_MARKER=CONSUMED',flush=True)
        token=frozen.token_from_existing_owner()
        opener=request.build_opener(
            request.HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
        result=create_once(raw,token,opener)
        print('A2W_OPERATION_NAME='+result['operation'],flush=True)
        print('A2W_OPERATION_STATUS='+result['result'],flush=True)
        print('A2W_RECEIPT_SAVED_ROOT_ONLY=YES',flush=True)
        print('A2W_CREATE_POST_COUNT=1 IAM_WRITES=0',flush=True)
        print('A2W_NO_HOSTED_HEALTH_PROOF_NO_PRODUCTION_GO',flush=True)
        print('A2W_PRODUCT=OFF PRODUCTION=OFF',flush=True)
        return 0
    except (Stop,OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
        msg=str(exc) if isinstance(exc,Stop) else 'INPUT_OR_ENV_STOP'
        print('STOP_A2W_NO_AUTOMATIC_RETRY_'+msg)
        print('A2W_CREATE_OUTCOME_MAY_BE_UNKNOWN_CHECK_RECEIPT_OR_NEW_SCOPED_READ_ONLY')
        print('A2W_PRODUCT_OFF_PRODUCTION_OFF')
        return 2

if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
