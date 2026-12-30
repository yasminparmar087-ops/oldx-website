"""7782299905: final single revised billing-OFF calibration; no replay or grants."""
import fcntl,json,os,re,runpy,sys,time
from datetime import datetime,timedelta
from pathlib import Path

HERE=Path(__file__).resolve().parent
x=runpy.run_path(str(HERE/'step05-mvp-session.py'))
a,b,g=x['a'],x['b'],x['g']
gate,sha,encode,save,bound,now=[x[k] for k in ('gate','sha','encode','save','bound','now')]
SERVICE=a['API']+'policytroubleshooter.googleapis.com'
NAME='projects/'+a['N']+'/services/policytroubleshooter.googleapis.com'
URL='https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot'
PIN='ebdc54dfacd2a8ee'

def conclusive(request,row):
    if row['status']!=200:
        return None
    body=row['body']
    reply=body.get('accessTuple',{})
    if any(reply.get(k)!=v for k,v in request['accessTuple'].items()):
        return None
    state=body.get('overallAccessState')
    return state if state in ('CAN_ACCESS','CANNOT_ACCESS') else None

def call(session,out,label,url,method='GET',body=None,deadline=None):
    gate(now()+timedelta(seconds=22)<deadline,'TIME_LIMIT')
    if method!='GET':
        save(out/(label+'.intent'),dict(url=url,method=method,body=body,utc=now().isoformat()))
    send=lambda:session.quota.request(method,url,json=body,timeout=(5,15),allow_redirects=False)
    request=(session.service_read(send,url,deadline) if method=='GET' and hasattr(session,'service_read')
             else send())
    with request as r:
        raw=r.content
        gate(len(raw)<=16*1024**2,'RESPONSE_SIZE')
        try:
            obj=json.loads(raw)
        except ValueError:
            obj={}
        gate(isinstance(obj,dict),'RESPONSE')
        reason=None
        if r.status_code!=200:
            reason=g['recovery']['reason'](raw)
        row=dict(status=r.status_code,body=obj,rawHash=sha(raw),reason=reason,utc=now().isoformat())
        g['save'](out/(label+'.raw'),raw)
        save(out/(label+'.json'),row)
        if r.status_code!=200:
            print(label,'HTTP',r.status_code,'reason',reason,flush=True)
        return row

def state(session,out,label,deadline):
    row=call(session,out,label,SERVICE,deadline=deadline)
    gate(row['status']==200 and row['body'].get('name')==NAME
         and row['body'].get('state') in ('ENABLED','DISABLED'),'SERVICE_STATE')
    return row['body']['state']

def operation(session,out,label,row,deadline):
    gate(row['status']==200,'OPERATION_HTTP')
    op=row['body']
    name=op.get('name','')
    gate(re.fullmatch(r'operations/[A-Za-z0-9._-]+',name),'OPERATION_NAME')
    i=0
    while not op.get('done'):
        gate(now()+timedelta(seconds=27)<deadline and i<24,'OPERATION_PENDING')
        time.sleep(3)
        i+=1
        p=call(session,out,label+'-poll-%02d'%i,b['SERVICE']+name,deadline=deadline)
        gate(p['status']==200 and p['body'].get('name')==name,'OPERATION_DRIFT')
        op=p['body']
    gate('error' not in op,'OPERATION_ERROR')
    return op

def restore(session,out,deadline):
    # A disable is permitted only after a verified owned successful enable.
    if not (out/'enable.intent').exists():
        return
    gate((out/'enable.json').exists(),'ENABLE_OUTCOME_UNCERTAIN')
    row=json.loads((out/'enable.json').read_bytes())
    if row['status']!=200:
        gate(state(session,out,'rejected-readback',deadline)=='DISABLED','ENABLE_OUTCOME_UNCERTAIN')
        print('API remains DISABLED; no retry or billing link.')
        return
    if not (out/'enable.verified').exists():
        op=operation(session,out,'enable-recovery',row,deadline)
        save(out/'enable.verified',op)
    gate(state(session,out,'before-disable',deadline)=='ENABLED','API_DRIFT')
    gate(not (out/'disable.intent').exists(),'DISABLE_OUTCOME_UNCERTAIN')
    try:
        row=call(session,out,'disable',SERVICE+':disable','POST',
                 {'disableDependentServices':False},deadline)
        op=operation(session,out,'disable',row,deadline)
    except Exception as exc:
        if type(exc).__name__ not in ('ReadTimeout','TimeoutError'):raise
        # The disable may have committed. Reconcile once, never resubmit.
        gate(state(session,out,'restored',deadline)=='DISABLED','DISABLE_OUTCOME_UNCERTAIN')
        save(out/'disable.verified',dict(reconciled=True,state='DISABLED'))
        return
    gate(state(session,out,'restored',deadline)=='DISABLED','RESTORE_HOLD')
    save(out/'disable.verified',op)
    print('Policy Troubleshooter API restored DISABLED',flush=True)

def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'PRIVATE_TERMINAL')
    journal,job,plan,owner,request,rows,oppin=x['prior'](Path.home())
    prev=journal/'session-7781233562'
    paths=list(prev.glob('closure-'+PIN+'*.json'))
    gate(len(paths)==1,'CLOSURE')
    p=paths[0]
    closure=bound(p,p.stem.removeprefix('closure-'))
    gate(closure['prior']==oppin and closure['billingOff'] and closure['temporaryDnsRestored'],'CLOSURE')
    report=bound(prev/'provider-readback.json',closure['files']['provider-readback.json'])
    old=bound(prev/'troubleshooter.json',closure['files']['troubleshooter.json'])
    gate(report['gaps']==[] and old['state']=='DISABLED','PRIOR_DRIFT')
    previous=journal/'g4-7782007561'
    auth=json.loads((previous/'approval.json').read_bytes())
    oldscope=bound(previous/('scope-'+auth['scope']+'.json'),auth['scope'])
    gate(auth['scope'].startswith('0a8e8f4e046bb5c4') and oldscope['packet']==a['PACK']
         and oldscope['owner']==owner,'PREVIOUS_SCOPE')
    failed=json.loads((previous/'tuple-00.json').read_bytes())
    raw=(previous/'tuple-00.raw').read_bytes()
    gate(sha(raw)==failed['rawHash'] and failed['status']==400
         and json.loads(raw).get('error',{}).get('status')=='INVALID_ARGUMENT','PREVIOUS_RESULT')
    gate(json.loads((previous/'restored.json').read_bytes())['body']['state']=='DISABLED'
         and (previous/'disable.verified').is_file()
         and json.loads((previous/'billing-off.json').read_bytes())['verified'] is True,'PREVIOUS_RECOVERY')
    out=journal/'g4-final-7782299905'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'PRIVATE_PATH')
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    gate(not (out/'approval.json').exists(),'PRIOR_ATTEMPT_RECONCILE_NO_REPLAY')
    queries=x['tuples'](plan)
    gate(queries==oldscope['queries'] and len(queries)==12,'TUPLES')
    old=queries[0]['accessTuple']
    gate(old==dict(principal='oldx-c2-web-mediator@bajuto-step05-synth.iam.gserviceaccount.com',
         permission='secretmanager.versions.access',
         fullResourceName='//secretmanager.googleapis.com/projects/bajuto-step05-synth/secrets/oldx-step05-v2-config'),'FIRST_TUPLE')
    name='projects/'+a['N']+'/secrets/oldx-step05-v2-config'
    q=dict(old,fullResourceName='//secretmanager.googleapis.com/'+name,
           conditionContext=dict(resource=dict(service='secretmanager.googleapis.com',
              name=name,type='secretmanager.googleapis.com/Secret')))
    queries=[dict(accessTuple=q)]
    start=now()
    stop=start+timedelta(minutes=6)
    recovery=start+timedelta(minutes=12)
    gate(recovery<x['START'],'INSUFFICIENT_WINDOW')
    scope=dict(prior=p.stem,packet=a['PACK'],owner=owner,project=a['P'],billing='OFF only; no relink',
               service=SERVICE,queries=queries,forwardStop=stop.isoformat(),recoverBy=recovery.isoformat(),
               restore='disable owned enable only, no dependent disable',iamChanges=False,dispatch=False)
    pin=sha(encode(scope))
    save(out/('scope-'+pin+'.json'),scope)
    phrase='G4 FINAL '+pin[:16]
    print('Final calibration: one v3beta request with numeric project and Secret resource context. No further tuples in this session.')
    print('Billing must remain OFF; if billing required stop. No grants, no hosted dispatch.')
    print('Private scope',out/('scope-'+pin+'.json'),'recovery by',recovery.isoformat())
    gate(input('Yasmin: type '+phrase+' or Enter to stop: ')==phrase and now()+timedelta(minutes=2)<stop,'NO_AUTHORITY')
    save(out/'approval.json',dict(scope=pin,phrase=phrase,utc=now().isoformat()))
    session=x['Session'](out,job,owner,plan)
    states=[]
    try:
        session.connect()
        gate(b['off'](session.call(b['LINK'])),'BILLING_NOT_OFF')
        gate(state(session,out,'initial',stop)=='DISABLED','API_DRIFT')
        try:
            row=call(session,out,'enable',SERVICE+':enable','POST',{},stop)
            op=operation(session,out,'enable',row,stop)
            save(out/'enable.verified',op)
            gate(state(session,out,'enabled',stop)=='ENABLED','ENABLE_HOLD')
            for i,query in enumerate(queries):
                row=call(session,out,'tuple-%02d'%i,URL,'POST',query,stop)
                answer=conclusive(query,row)
                print('G4 tuple',i+1,'HTTP',row['status'],'state',row['body'].get('overallAccessState','UNKNOWN'),flush=True)
                if answer is None:
                    print('G4 HOLD: no further tuples.')
                    break
                states.append(answer)
        finally:
            restore(session,out,recovery)
            gate(b['off'](session.call(b['LINK'])),'BILLING_NOT_OFF')
            save(out/'billing-off.json',dict(verified=True,utc=now().isoformat()))
            print('BILLING OFF verified')
    finally:
        if session.sessions:
            for s in session.sessions:
                s.close()
        print('Conclusive current pre-grant tuples:',len(states),'/1; G4 full proof not established. No repeated diagnostic.')
        print('Product OFF. Production OFF. No hosted dispatch.')

if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,64}',label) else type(exc).__name__))
