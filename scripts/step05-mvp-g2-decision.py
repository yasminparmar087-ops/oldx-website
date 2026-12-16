"""Read-only private G2 joins. No authentication, network, subprocess or scanner."""
import hashlib,json,os,re,sys,tempfile
from collections import Counter
from datetime import datetime,timezone,timedelta
from pathlib import Path

HERE=Path(__file__).resolve().parent
DOC=HERE.parent/'docs'
REPORT='2d5a28e5fa1e483ca00a6b2536178617111714efbebcd07a9218297c3513a89a'
DISCOVERY='8702a3dbfcfc1085941fc510688c09e821518b8036189bedf001be6188423daf'
DB='43fdae4dcd256598cbbcf7c5c0078ed62a389420ce4f6fe79d138beab84d87a5'
END=datetime.fromisoformat('2026-12-17T06:25:18+00:00')
ROLES=['backend','gateway','mediator','reader']
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
encode=lambda x:json.dumps(x,sort_keys=True,separators=(',',':')).encode()
now=lambda:datetime.now(timezone.utc)


def need(ok,label):
    if not ok:
        raise ValueError(label)


def checked(path,pin):
    need(path.resolve()==path and path.is_file(),'PATH')
    raw=path.read_bytes()
    need(SHA(raw)==pin,'HASH_'+path.name.split('.')[0].upper()[:24])
    return raw


def read(path,pin):
    return json.loads(checked(path,pin))


def write(path,data):
    raw=encode(data)
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return SHA(raw)


def catalogue():
    body=(DOC/'STEP05_RUNTIME_RESIDUAL.md').read_text()
    rows={}
    for line in body.splitlines():
        if line.startswith('| [CVE-'):
            link,off,candidate,note=line.split(' | ')[:4]
            cve,url=re.fullmatch(r'\| \[(CVE-\d{4}-\d+)\]\(([^)]+)\)',link).groups()
            need(url=='https://security-tracker.debian.org/tracker/'+cve and cve not in rows,'ADVISORY')
            rows[cve]=dict(source=url,off=off,candidate=candidate,analysis=note.rstrip(' |'))
    need(len(rows)==20,'MATRIX')
    return rows


def matches(scan):
    result=set()
    need(not scan.get('ignoredMatches'),'FILTER')
    for item in scan['matches']:
        v,p=item['vulnerability'],item['artifact']
        identity=[v['id'],v.get('namespace'),v['severity'],p['name'],p['version'],p['type'],v.get('fix')]
        result.add(SHA(encode(identity)))
    return result


def classify(groups,historical):
    need(Counter(x['identity'][2] for x in groups.values())==
         Counter(High=10,Medium=14,Low=6,Negligible=11),'SEVERITY')
    cat=catalogue()
    rows={}
    for key,row in groups.items():
        ident=row['identity']
        cve,ns,level,pkg,ver,kind,fix=ident
        need(SHA(encode(ident))==key and sorted(row['roles'])==ROLES and kind=='deb'
             and re.fullmatch('CVE-[0-9]{4}-[0-9]+',cve) and row['historical']==(key in historical)
             and not (fix or {}).get('versions'),'ROW')
        if key not in historical:
            need((cve,level,pkg)==('CVE-2026-148716','Low','libc6'),'DELTA')
        item=rows.setdefault(cve,dict(cat.get(cve,{}),groups=[],roles=ROLES))
        item['groups'].append(key)
        valid=(cve.split('-')[-1] in {'95619','102010','114690','114691','115455','115456','125709'}
               and pkg in {'gcc-14','gcc-14-base','libatomic1','libgcc-s1','libstdc++6'} and ver=='14.2.0-19'
               or cve in ('CVE-2026-121481','CVE-2026-95690') and pkg in
               {'openssl','libssl3t64','openssl-provider-legacy'} and ver=='3.5.10-1~deb13u1'
               or cve in cat and pkg=='libc6' and cve in {k for k in cat if k.startswith(('CVE-201','CVE-2026-14'))} and ver=='2.41-12+deb13u6')
        if not valid or cve not in cat:
            item.update(off='HOLD',candidate='HOLD',unmapped=True)
    need(len(historical.intersection(groups))==40,'HISTORY')
    need(len(rows)==20,'UNIQUE_CVE_COUNT')
    return rows


def exposure(role,config,inv,base_count,spec):
    cfg=config['config']
    need(cfg['Entrypoint']==['/nodejs/bin/node'] and cfg['User']=='65532:65532'
         and cfg['Cmd']==['functions/staging-marketplace/four-role/'+role+'.mjs']
         and cfg['WorkingDir']=='/app' and not cfg.get('Volumes') and not cfg.get('Healthcheck')
         and config['architecture']=='amd64' and config['os']=='linux','STARTUP')
    flags=[]
    env=set(cfg['Env'])
    if env!={'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt','SSL_CERT_DIR=/etc/ssl/certs',
             'OPENSSL_CONF=/etc/ssl/openssl.cnf','NODE_ENV=production','OLDX_H2AH_ENABLED=false'}:
        flags.append('IMAGE_ENV')
    container,=spec['containers']
    if spec.get('volumes') or any(container.get(k) for k in ('command','args','volumeMounts','envFrom')) or any(
        x.get('name') not in ('OLDX_H2AH_ENABLED','OLDX_H2AH_PRIVATE_REHEARSAL') or x.get('value')!='false'
        for x in container.get('env',[])):
        flags.append('OFF_OVERRIDE')
    extra={k:v for layer in inv['layers'][base_count:] for k,v in layer['native'].items()}
    if extra:
        flags.append('ADDITIONAL_NATIVE_OR_WASM')
    files=inv['files']
    for name in (role,'server','bindings','bootstrap','contract','protocol'):
        relative='functions/staging-marketplace/four-role/'+name+'.mjs'
        if files.get('app/'+relative)!=['sha256',SHA((HERE.parent/relative).read_bytes())]:
            flags.append('REVIEW_SOURCE_'+name.upper())
    if any(re.search(r'(^|/)(gconv|locale-archive|ld\.so\.preload|resolv\.conf)(/|$)|\.(mo|cat)$',k)
           for k in files):
        flags.append('LOCALE_LOADER_OR_RESOLVER')
    native={k:v for layer in inv['layers'][:base_count] for k,v in layer['native'].items()}
    need('nodejs/bin/node' in native and any(k.endswith('libstdc++.so.6.0.33') for k in native)
         and all(files.get(k)==['sha256',v] for k,v in native.items() if k in files)
         and 'nodejs/bin/node' in files,'NATIVE_BINDING')
    if not all(any(k.endswith('/'+name) and k in files for k in native)
               for name in ('libc.so.6','libssl.so.3','libcrypto.so.3','libstdc++.so.6.0.33')):
        flags.append('NATIVE_LIBRARY_COVERAGE')
    return dict(flags=flags,additional=extra,baseNative=SHA(encode(native)),startup=SHA(encode(cfg)))


def child(folder,role,ref,m,base,record,spec):
    pin=record['completed'][role]
    r=read(folder/'verified.json',pin)
    need(r['subject']==ref and r['expiry']==record['expiry'] and r['dbSHA256']==DB,'RECEIPT')
    inv=read(folder/'file-inventory.json',r['inventory'])
    cfg=read(folder/'config.json',m['config']['digest'][7:])
    count=len(base['layers'])
    need(inv['image']==ref and m['config']['digest']=='sha256:'+inv['configSha256']
         and inv['diffIDs']==cfg['rootfs']['diff_ids']
         and len(inv['diffIDs'])==len(inv['layers'])==len(m['layers']) and m['layers'][:count]==base['layers'],'LAYERS')
    raw=read(folder/'syft.json',r['rawSyft'])
    bom=read(folder/'grype-input.json',r['sbomSha256'])
    report=read(folder/'grype.json',r['grypeSha256'])
    need(raw['source']==bom['source'] and bom['source']['metadata']['imageID']==m['config']['digest']
         and report['source']['target']==bom['source']['metadata'] and matches(report)==set(record['groups'])
         and report['descriptor']['db']['status']['valid'] is True,'COVERAGE')
    return dict(image=ref,receipt=pin,config=m['config']['digest'],inventory=r['inventory'],
                syft=r['rawSyft'],corrected=r['sbomSha256'],grype=r['grypeSha256'],
                exposure=exposure(role,cfg,inv,count,spec))


def main():
    os.umask(0o077)
    need(os.geteuid()==0,'PRIVATE_OWNER')
    g={'__name__':'offline'}
    exec(checked(HERE/'step05-mvp-g2.py','e526ac1fe255d4a3e90521b5f315ad10c313c759f65c6e47ddb38708979600cc'),g)
    path,=Path.home().glob('step05-review-*/g2-review-4pd8kp07.json')
    root=path.parent
    discovery=read(path,DISCOVERY)
    checked(Path(discovery['decision']),g['DECISION'])
    checked(DOC/'STEP05_SINGLE_OWNER_AMENDMENT.md',g['AMENDMENT'])
    hold_path,=[p for p in root.glob('hosted-HOLD-*.json') if SHA(p.read_bytes())==g['HOLD']]
    hold=read(hold_path,g['HOLD'])
    images=g['subjects'](root,hold)
    claim=json.loads((root/('command-g2-'+DISCOVERY[:16]+'.claimed')).read_bytes())
    need(re.fullmatch('runtime-g2-[a-z0-9_]{8}',claim['directory']),'CLAIM')
    folder=root/claim['directory']
    r=read(folder/'risk-review.json',REPORT)
    need(r['decision']=='PENDING_OWNER_REVIEW' and r['db']==DB and not r['failures'] and sorted(r['completed'])==ROLES and
         datetime.fromisoformat(r['expiry'])==END and not any(r[k] for k in
         ('runtimeApproved','deploymentAllowed','activationAllowed')),'REVIEW')
    plan=read(folder/'plan.json',r['plan'])
    need(r['plan'].startswith('38f939e23572da72') and plan['hold']==g['HOLD'] and plan['db']==DB,'PLAN')
    prior=read(Path(discovery['pinned']['priorBaseReport']),g['PINS']['priorBaseReport'])
    rows=classify(r['groups'],matches(prior))
    subjects={}
    for role in ROLES:
        spec=hold['privateOff'][role]['spec']['template']['spec']
        ref=spec['containers'][0]['image']
        need(plan['subjects'][ref]==role,'ROLE')
        subjects[role]=child(folder/role,role,ref,images[ref],images['base'],r,spec)
    need(len({s['exposure']['baseNative'] for s in subjects.values()})==1,'BASE_DRIFT')
    flags={k:s['exposure']['flags'] for k,s in subjects.items() if s['exposure']['flags']}
    gaps=[c for c,row in rows.items() if row.get('unmapped')]
    out=Path(tempfile.mkdtemp(prefix='runtime-review-',dir=root))
    binding=dict(report=REPORT,plan=r['plan'],db=DB,expiry=END.isoformat(),subjects=subjects,
        buildReceipt=g['RECEIPT'],hold=g['HOLD'],model=g['DECISION'],amendment=g['AMENDMENT'],
        historical=g['PINS']['priorBaseReport'],base=g['BASE'],archive=hold['archive'],
        mitigationReview=SHA((DOC/'OLDX_CURRENT_HANDOFF.md').read_bytes()),
        baseRecipe=SHA((HERE.parent/'deployment/four-role/Dockerfile.v2-custom-base').read_bytes()),
        compiler=SHA(Path(__file__).read_bytes()),analysis=SHA((DOC/'STEP05_RUNTIME_RESIDUAL.md').read_bytes()))
    decisions={mode:dict(Counter(item[mode] for item in rows.values())) for mode in ('off','candidate')}
    public=write(out/'redacted.json',dict(report=REPORT,expiry=END.isoformat(),advisories=rows,recommendationsBeforeRoleHolds=decisions,
        roleHolds=flags,unmapped=gaps,findings={k:dict(identity=v['identity'],historical=v['historical'])
        for k,v in r['groups'].items()},executionAllowed=False))
    binding['redacted']=public
    review=write(out/'review.json',dict(binding=binding,findings=r['groups'],advisories=rows,
        mandatoryRoleHolds=flags,unmapped=gaps,reviewedUTC=now().isoformat(),executionAllowed=False))
    choices={c:dict(groups=row['groups'],commonRoles=[k for k in ROLES if k not in flags],
                    recommendation=dict(off=row['off'],candidate=row['candidate']),
                    off=None,candidate=None,rationale=None,exceptions={k:dict(off='HOLD',candidate='HOLD',
                    reasons=v) for k,v in flags.items()}) for c,row in rows.items()}
    draft=write(out/'owner-decision.draft.json',dict(review=review,binding=binding,choices=choices,
        owner=None,utc=None,nonce=None,authenticatedReceipt=None,approved=False,executionAllowed=False))
    cutoff=END-timedelta(minutes=300)
    packet=dict(status='HOLD',executionAllowed=False,product=False,production=False,review=review,draft=draft,
        gates=dict(cost='Settle gross INR including lag, trial and conversion. USD 6/12 alerts, stop 12, reserve 3, ceiling 15.',
            g4='12 domains, projected and actual no drift, no unknown or delegated paths. ETag preimages and guarded inverse.',
            off='Absent only. Internal Invoker, VPC all traffic, min 0 max 1, concurrency 1, health, immutable OFF pin 100%.',
            candidate='No dispatch before UID/digest, resolver, numeric mounts, private tag 0%, distinct controller/observer/lifecycle SPKI and generation binding.',
            g8='Stop, settle, restore OFF, retire candidates, remove only owned generations, revoke approved deltas, verify billing unlink and lag.'),
        limits=dict(requests=20,signatures=6,statusReads=24,minutes=20,actors=2,products=1),
        journey=['save','publish','list','detail','edit','withdraw'],
        negatives=['guest','revoked','cross-owner','role','malformed','replay','quota','stop'],
        signerPins=dict(controller=None,observer=None,lifecycle=None),
        binding=binding,privateOff=hold['privateOff'],target=hold['target'],budget=hold['budget'],
        admission=SHA((DOC/'STEP05_HOSTED_ADMISSION.md').read_bytes()),latestStartExclusive=cutoff.isoformat(),
        minutes=dict(off=180,runEnd=200,recovered=300),laggedGross=None,trialAndForecast=None,
        approvalScopes={k:None for k in ('billing','off','iamConfig','signing','population','activation','run','recovery')},
        receipts={k:None for k in ('ownerDecision','projectedG4','effectiveG4','credentialClosure','offPins',
            'fixture','controller','observer','activationGeneration','lifecycle','storage7plus7','journey6',
            'negativeQuotaStop','settlement','rollbackG8')})
    packet['evidenceWindowOpen']=now()<cutoff
    packet['privateDecisionRequired']=True
    hosted=write(out/'hosted-HOLD.json',packet)
    print('Verified 4/4, 41 groups. Unique CVEs',len(rows),'unmapped',gaps,'role holds',flags)
    print('Conditional recommendations before role holds',decisions)
    print('Redacted',public,'review',review,'decision draft',draft,'hosted HOLD',hosted)
    print('Private directory',out.name,'evidence',('EXPIRED' if now()>=END else 'within DB window'),
          'hosted window',('CLOSED' if now()>=cutoff else 'time remaining only'))
    print('No approval. Product OFF. Production OFF.')


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        label=str(exc)
        sys.exit('HOLD '+(label if re.fullmatch('[A-Z0-9_]{2,64}',label) else type(exc).__name__))
