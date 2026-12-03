# Bajuto Step05 — owner post-A3O authenticated private OFF health returned HTTP 404, cleanup PASS (2026-12-03)

## Owner actual screenshot ~21:59 IST

Owner root WSL executed independently approved corrected runner from pinned source commit `97cde6b65f3f52ce99647c04986004a77b5dc0a6`, SHA256 `ce38ca8066d8dd4eeef6ab6b531aa8a1f82dbe12c109aa2e9124068bf99e916b`, checked OK. Output:

```text
step05-post-a3o-private-off-health-fixed-20261203.py: OK
POST_A3O_ONE_SHOT_MARKER=CONSUMED
POST_A3O_HEALTH=NOT_PASS
POST_A3O_EVIDENCE=SAVED
POST_A3O_OUTCOME_CLASS=HTTP_ERROR
POST_A3O_HTTP_STATUS=404
POST_A3O_IAM_CLEANUP=VERIFIED
POST_A3O_WORKFLOW_CLEANUP=VERIFIED
POST_A3O_FORWARD_STOP=NONE
POST_A3O_CLEANUP_STOP=NONE
```

The second owner-approved one-shot DID reach the Workflow execution. The runner's `terminal_summary()` extracts the status code only from the **terminal execution's** error payload with `HttpError` tag, not the administrative get/create responses. This is a real HTTP error on the single Workflows OIDC `GET <Gateway default run.app root>/healthz` call. **One-shot marker consumed; NEVER retry or reset, reuse old approval, recreate the Workflow or re-grant IAM.** IAM conditional Invoker was removed and its removal verified, temporary Workflow deletion verified; private root-only journal retains the bounded execution evidence. No public ingress/Product/Production changes authorized.

## Independent source facts about HTTP 404

- Deployed proposed Gateway image was immutable digest pinned to Dockerfile.gateway with entrypoint `functions/staging-marketplace/four-role/gateway.mjs`; that file starts `runFourRole('gateway')` from `functions/staging-marketplace/four-role/server.mjs`.
- The source server handles exact **GET /healthz** before any `bound()` gate and replies **HTTP 200**, JSON `{ok:true,role:'gateway',state:bound()?'BOUND':'OFF',productReady:false}`. An observed 404 is therefore **inconsistent with reaching this exact source handler**, under the unverified assumption the deployed image and route are identical. It does not prove which layer returned it.
- Official Google Cloud Run troubleshooting: a 404 can stem from incorrect URL or application route, or a request blocked **before the container** by internal ingress restrictions/default run.app URL disabled; in the latter cases a 404 may not appear in Cloud Run revision request logs. https://docs.cloud.google.com/run/docs/troubleshooting#http_404_not_found
- Official Workflows docs: same-project Workflows can call an internal-only Cloud Run service via the **default run.app URL** and OIDC identity; still subject to actual deployment and network/authorization configuration. https://docs.cloud.google.com/workflows/docs/calling-run-functions
- Existing A3I control-plane private+default-URI-enabled checks PASS, so do not assume wrong URL or disabled URL without runtime evidence.
- This **404 is not A3J's old generic authorization error**; do not conflate the historical tests or change IAM/ingress based on speculation.

## One local-only next diagnostic — zero Cloud calls, no existing resource changes

Original source already saves complete (sensitive) `EXECUTION_TERMINAL_EVIDENCE` in `/root/.oldx-step05-post-a3o-private-off-health-once-20261203.jsonl`. Do NOT paste/upload the private journal, URLs, IAM policy, tokens or raw error bodies to Codex/GitHub/ChatGPT. A narrow owner WSL **local-only** command can inspect that journal and print only allowlisted classifications of the 404 body and Content-Type (HTML/JSON/TEXT/NONE/OTHER), not raw values. Example:

```bash
python3 -I -B - <<'PY'
import json, os, stat
p='/root/.oldx-step05-post-a3o-private-off-health-once-20261203.jsonl'
try:
 s=os.lstat(p)
 if not(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=8*1024*1024):
  raise ValueError()
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f: raw=f.read(8*1024*1024+1)
 if len(raw)!=s.st_size: raise ValueError()
 events=[json.loads(line) for line in raw.splitlines()]
 matches=[v for v in events if isinstance(v,dict) and v.get('event')=='EXECUTION_TERMINAL_EVIDENCE']
 if len(matches)!=1: raise ValueError()
 record=matches[0]
 if record.get('httpStatus')!=404 or record.get('category')!='HTTP_ERROR': raise ValueError()
 e=record['execution']; err=e.get('error')
 if not isinstance(err,dict): raise ValueError()
 payload=err.get('payload'); data=json.loads(payload) if isinstance(payload,str) else {}
 if not isinstance(data,dict): data={}
 status=data.get('code'); tags=data.get('tags')
 if status!=404 or not isinstance(tags,list) or 'HttpError' not in tags: raise ValueError()
 body=data.get('body')
 if isinstance(body,dict): body_kind='JSON'
 elif isinstance(body,str):
  b=body.lstrip().lower()
  body_kind=('NONE' if not b else 'HTML' if b.startswith('<!doctype html') or b.startswith('<html') else 'JSON' if b.startswith('{') or b.startswith('[') else 'TEXT')
 elif body is None: body_kind='NONE'
 else: body_kind='OTHER'
 headers=data.get('headers')
 content='NONE'
 if isinstance(headers,dict):
  values=[v for k,v in headers.items() if isinstance(k,str) and k.lower()=='content-type']
  if values:
   v=values[0]
   if isinstance(v,list): v=v[0] if v else ''
   if isinstance(v,str):
    v=v.lower()
    content='HTML' if 'text/html' in v else 'JSON' if 'application/json' in v else 'TEXT' if 'text/plain' in v else 'OTHER'
 print('A3T_TERMINAL_ERROR=HTTP_404_CONFIRMED')
 print('A3T_ERROR_BODY_KIND='+body_kind)
 print('A3T_RESPONSE_CONTENT_TYPE='+content)
 print('A3T_RAW_JOURNAL_SHARED=NO')
 print('A3T_CLOUD_CALLS=0')
 print('A3T_RESOURCE_WRITES=0')
except (OSError,ValueError,TypeError,KeyError,RecursionError,UnicodeDecodeError,OverflowError):
 print('A3T_STOP=LOCAL_JOURNAL_CLASSIFICATION_UNAVAILABLE')
PY
```

Even an HTML-looking body is only a **hint** to a frontend/platform response, not proof of ingress. The next potentially decisive independent source is a separately scoped *read-only* Cloud Run request-log query around this **new** execution (not the consumed A3O old audit window). If this 404 is absent from revision logs it strengthens, but does not prove, a platform ingress rejection; if present with `/healthz`, investigate image/revision routing, not change public ingress. Design one bounded query with no sensitive log leak, then seek specific approval if needed.

**Current status:** `POST_A3O_NEW_LIVE_HEALTH_HTTP_404_NOT_PASS`, `POST_A3O_IAM_CLEANUP_VERIFIED`, `POST_A3O_WORKFLOW_CLEANUP_VERIFIED`, `POST_A3O_ONE_SHOT_CONSUMED`, `STEP05_ACTIVE`, `PRODUCT_OFF`, `PRODUCTION_OFF`; G2/G4/G8, inherited IAM, provenance, HIGH scan findings, secrets and launch HOLD.
