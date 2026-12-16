"""Owner-only private OFF deployment and guarded service policy operations."""
import copy,fcntl,json,os,re,runpy,signal,sys,time
from datetime import datetime,timedelta
from pathlib import Path
HERE=Path(__file__).resolve().parent
f=runpy.run_path(str(HERE/'step05-mvp-g4-final.py'))
x,a,b=f['x'],f['a'],f['b']
gate,sha,encode,save,bound,now=[x[k] for k in ('gate','sha','encode','save','bound','now')]
ROOT='https://asia-south1-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/'+a['P']+'/services'
ROLES=('reader','backend','gateway','mediator')


def retained(journal,op):
    prev=journal/'session-7781233562'
    path,=prev.glob('closure-'+f['PIN']+'*.json')
    closure=bound(path,path.stem[8:])
    gate(closure['prior']==op and closure['billingOff'] and closure['temporaryDnsRestored'],'SESSION')
    def old(name):
        return bound(prev/name,closure['files'][name])
    gate(old('provider-readback.json')['gaps']==[],'PROVIDER_GAPS')
    auth=old('approval.json')
    trial=bound(prev/('TRIAL-'+auth['scope']+'.json'),auth['scope'])
    cal=journal/'g4-final-7782299905'
    pin=json.loads((cal/'approval.json').read_bytes())['scope']
    gate(pin.startswith('6f6e32f0af3e3098'),'CALIBRATION')
    scope=bound(cal/('scope-'+pin+'.json'),pin)
    result=json.loads((cal/'tuple-00.json').read_bytes())
    gate(scope['packet']==a['PACK'] and f['conclusive'](scope['queries'][0],result)=='CANNOT_ACCESS'
         and json.loads(bound_raw(cal/'tuple-00.raw',result['rawHash']))==result['body']
         and json.loads((cal/'billing-off.json').read_bytes())['verified'] is True
         and (cal/'disable.verified').is_file(),'CALIBRATION_DRIFT')
    return trial,pin


def bound_raw(path,pin):
    data=path.read_bytes()
    gate(sha(data)==pin,'RAW_DRIFT')
    return data


def validate(spec,live):
    meta=live['metadata']
    cfg=live['spec']['template']
    want=spec['spec']['template']
    ann=meta['annotations']
    gate(meta['name']==spec['metadata']['name'] and meta['uid'] and meta['resourceVersion']
         and ann['run.googleapis.com/ingress']=='internal'
         and ann.get('run.googleapis.com/invoker-iam-disabled','false')=='false','PRIVATE')
    for key,v in want['metadata']['annotations'].items():
        actual=cfg['metadata']['annotations'][key]
        gate(json.loads(actual)==json.loads(v) if key.endswith('network-interfaces') else actual==v,'NETWORK')
    t=cfg['spec']
    gate(not t.get('volumes') and all(t[k]==want['spec'][k] for k in
         ('serviceAccountName','containerConcurrency','timeoutSeconds')),'ATTACHMENT')
    container,=t['containers']
    expected,=want['spec']['containers']
    gate(all(container[k]==expected[k] for k in ('image','command','args','env'))
         and not container.get('volumeMounts') and not container.get('envFrom')
         and container['ports'][0]['containerPort']==8080
         and container['startupProbe']['httpGet']['path']=='/health','OFF_DRIFT')
    status=live['status']
    rev=status['latestReadyRevisionName']
    gate(rev and status['latestCreatedRevisionName']==rev and str(status['observedGeneration'])==str(meta['generation'])
         and any(r['type']=='Ready' and r['status']=='True' for r in status['conditions']),'READY')
    route,=status['traffic']
    gate(route.get('revisionName')==rev and route['percent']==100 and not route.get('tag'),'TRAFFIC')
    return rev


def invokers(plan):
    byname={v['metadata']['name']:k for k,v in plan['privateOff'].items()}
    principals={plan['target']['uids'][role]:spec['spec']['template']['spec']['serviceAccountName']
                for role,spec in plan['privateOff'].items()}
    principals[plan['target']['uids']['client']]='oldx-step05-v2-client@'+a['P']+'.iam.gserviceaccount.com'
    edges={role:[] for role in ROLES}
    for uid,perm,res in plan['rights']:
        if perm=='run.routes.invoke':
            edges[byname[res.rsplit('/',1)[1]]].append('serviceAccount:'+principals[uid])
    gate(sum(map(len,edges.values()))==7,'INVOKERS')
    return edges


def restricted(policy,members,expiry):
    gate(policy.get('etag') and not policy.get('bindings') and not policy.get('auditConfigs'),'IAM_PREIMAGE')
    return dict(policy,version=3,bindings=[dict(role='roles/run.invoker',members=sorted(members),
        condition=dict(title='Step05SyntheticOnly',expression="request.time < timestamp('"+expiry+"')"))])


class Hosted(x['Session']):
    def call(self,url,method='GET',body=None):
        if method=='POST' and url==ROOT:
            with self.sessions[0].post(url,json=body,allow_redirects=False,timeout=(5,30)) as response:
                gate(response.status_code in (200,201),'CREATE_HTTP_'+str(response.status_code))
                return response.json()
        return super().call(url,method,body)

    def policy(self,role):
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']
        return self.call(url+':getIamPolicy?options.requestedPolicyVersion=3')

    def grant(self,role,approved):
        before=self.policy(role)
        gate(before==approved['before'],'IAM_DRIFT')
        after=restricted(before,invokers(self.plan)[role],approved['expiry'])
        gate(after==approved['after'] and approved['expiry']==self.stop.isoformat().replace('+00:00','Z')
             and now()<self.stop,'GRANT_SCOPE')
        save(self.out/(role+'.baseline'),before)
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']+':setIamPolicy'
        actual=self.write(role+'-grant',url,'POST',dict(policy=after))
        gate(actual.get('bindings')==after['bindings'] and self.policy(role)==actual,'IAM_READBACK')

    def undo(self,role):
        if not (self.out/(role+'-grant.intent')).exists():
            return
        before=json.loads((self.out/(role+'.baseline')).read_bytes())
        after=json.loads((self.out/(role+'-grant.response')).read_bytes())
        current=self.policy(role)
        gate(current==after and current.get('etag') and now()<self.recover_by,'UNDO_DRIFT')
        url=a['RUN']+self.plan['privateOff'][role]['metadata']['name']+':setIamPolicy'
        inverse=dict(before,etag=current['etag'],version=3,bindings=[])
        self.write(role+'-undo',url,'POST',dict(policy=inverse))
        gate(not self.policy(role).get('bindings'),'UNDO_VERIFY')
        save(self.out/(role+'.revoked'),dict(utc=now().isoformat()))

    def ready(self,url,uid,revision=None):
        for _ in range(50):
            gate(now()+timedelta(seconds=30)<self.stop,'WINDOW')
            data=self.call(url)
            gate(data['metadata']['uid']==uid,'REPLACED')
            st=data.get('status',{})
            if str(st.get('observedGeneration'))==str(data['metadata']['generation']):
                ready=next((v['status'] for v in st.get('conditions',[]) if v['type']=='Ready'),None)
                gate(ready!='False','REVISION_FAILED')
                if ready=='True' and (not revision or len(data['spec']['traffic'])==1 and data['spec']['traffic'][0].get('revisionName')==revision and not data['spec']['traffic'][0].get('latestRevision')):
                    return data
            time.sleep(4)
        raise ValueError('PENDING_REVISION')

    def deploy(self,role):
        spec=self.plan['privateOff'][role]
        name=spec['metadata']['name']
        gate(re.fullmatch('oldx-c2-(mediator|gateway|backend|kms-reader)-h2ah',name),'SERVICE')
        url=ROOT+'/'+name
        with self.sessions[0].get(url,timeout=(5,15),allow_redirects=False) as r:
            gate(r.status_code==404 and r.json()['error']['status']=='NOT_FOUND','COLLISION')
        created=self.write(role+'-create',ROOT,'POST',spec)
        uid=created['metadata']['uid']
        live=self.ready(url,uid)
        rev=validate(spec,live)
        gate(not self.policy(role).get('bindings'),'INVOKER_DRIFT')
        update=copy.deepcopy(spec)
        update['metadata']['resourceVersion']=live['metadata']['resourceVersion']
        update['spec']['traffic']=[dict(revisionName=rev,percent=100)]
        self.write(role+'-pin',url,'PUT',update)
        pinned=self.ready(url,uid,rev)
        gate(validate(spec,pinned)==rev,'PIN_DRIFT')
        policy=self.policy(role)
        gate(not policy.get('bindings'),'INVOKER_DRIFT')
        save(self.out/(role+'.off'),dict(service=pinned,policy=policy,verifiedAt=now().isoformat()))
        print(role,'private OFF revision pinned. No hosted journey claim.',flush=True)

    def forward(self,scope):
        gate(b['off'](self.call(b['LINK'])) and now()<self.stop,'LINK_DRIFT')
        self.write('link',b['LINK'],'PUT',dict(billingAccountName=self.account))
        save(self.out/'link.verified',self.wait_link(True))
        self.budget_read()
        for role in ROLES:
            gate(now()+timedelta(minutes=5)<self.stop,'FORWARD_LIMIT')
            self.deploy(role)


def main():
    os.umask(0o077)
    gate(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'PRIVATE_TERMINAL')
    journal,job,plan,owner,request,_,op=x['prior'](Path.home())
    trial,pin=retained(journal,op)
    out=journal/'hosted-7782498549'
    out.mkdir(mode=0o700,exist_ok=True)
    gate(out.resolve()==out and out.stat().st_uid==0 and not out.stat().st_mode&0o077,'PRIVATE')
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    s=Hosted(out,job,owner,plan)
    gate(trial['account']==s.account and trial['owner']==owner and trial['inversePin']==request['billingInverse'],'ACCOUNT')
    approval=out/'approval.json'
    if approval.exists():
        auth=json.loads(approval.read_bytes())
        scope=bound(out/('OFF-'+auth['scope']+'.json'),auth['scope'])
        gate(scope['packet']==a['PACK'] and scope['owner']==owner and scope['account']==s.account
             and scope['runner']==sha(Path(__file__).read_bytes()),'RECOVERY_SCOPE')
        if (out/'unlinked.json').exists() or not (out/'link.intent').exists():
            print('No replay. Preserve prior OFF journal.')
            return
        forward=False
    else:
        start=now()
        gate(start<x['START'],'HOSTED_WINDOW_CLOSED')
        scope=dict(packet=a['PACK'],calibration=pin,owner=owner,account=s.account,runner=sha(Path(__file__).read_bytes()),
            cost=trial['cost'],start=start.isoformat(),stop=(start+timedelta(minutes=40)).isoformat(),
            recoverBy=(start+timedelta(minutes=60)).isoformat(),services=plan['privateOff'],
            recovery='keep only disabled private rollback baselines, guarded unlink owned billing link',
            billingInverse=request['billingInverse'],iam=False,candidate=False,dispatch=False)
        print('Retained cost envelope',trial['cost'])
        print('Only if existing combined bounds still cover all lag, four OFF starts and recovery, same trial, no concurrent activity.')
        print('One guarded link, verify alert, create four absent internal OFF services and pin traffic. Retain OFF and unlink even on failure.')
        print('Stop on drift or projected USD 12. Ctrl-C for recovery. No IAM grant or candidate dispatch.')
        auth=x['approve'](out,'OFF',scope,min(x['START'],start+timedelta(minutes=5)))
        save(approval,auth)
        forward=True
    s.stop=datetime.fromisoformat(scope['stop'])
    s.recover_by=datetime.fromisoformat(scope['recoverBy'])
    gate(now()<s.recover_by<=x['END'],'RECOVERY_EXPIRED')
    signal.signal(signal.SIGALRM,lambda *_:sys.exit('TIME_LIMIT'))
    try:
        s.connect()
        try:
            if forward:
                signal.alarm(max(1,int((s.stop-now()).total_seconds())))
                acct=s.call(b['BILL']+s.account)
                gate(acct.get('open') is True and acct['name']==s.account and now()<x['START'],'TRIAL_DRIFT')
                s.forward(scope)
        finally:
            signal.alarm(0)
            s.recover(dict(temporaryDNS=False))
    finally:
        if s.sessions:
            for session in s.sessions:
                session.close()
        record=dict(scope='private OFF only',prior=op,files={p.name:sha(p.read_bytes()) for p in out.iterdir()
                    if p.is_file() and not p.name.startswith('receipt-')},off=[r for r in ROLES if (out/(r+'.off')).exists()],
                    billingOff=(out/'unlinked.json').exists(),candidate=False,hostedJourney=False,g8='HOLD',step05='HOLD')
        pin=sha(encode(record))
        receipt=out/('receipt-'+pin+'.json')
        if not receipt.exists():
            save(receipt,record)
        print('OFF pins',len(record['off']),'billing OFF receipt',record['billingOff'],'HOLD',pin)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z_0-9]{2,64}',label) else type(exc).__name__))
