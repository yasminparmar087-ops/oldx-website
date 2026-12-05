#!/usr/bin/env python3
"""A3Z phase 1: independently authenticate all three exact new child manifests and signed build receipts."""
import hashlib,json,os,pathlib,re,runpy,sys,tempfile,urllib.request
P=pathlib.Path('/root/.local/state')
OLD=P/'oldx-a3y-managed-three-once-20261205'
OUT=P/'oldx-a3z-three-signed-20261205'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
REF='c404b3eb96f0d9b2336687977768ad331c9e47d0/'
RECIPE='988c99c7437a3991bef0fdaa3cacc13c278bed54/deployment/four-role/a3y-three-role-build.request.json'
RECIPE_PIN='8ade92a22cd768305c351401ac989390078772e9352371e00f8da21352870d65'
JOB='f5711b63-f354-4ac7-bace-a53b2fb28a01'
SRC='b1168587a1e939f60b17de9ba5624e369b539676'
PREFIX='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'
TAG='a3y-b116858-coherent-source-once'
ROLES={'mediator':('oldx-c2-mediator-h2ah','6b97c0f9cb2f3b74f075b5fdd40bc6c8bda11db58a0ba2cd7b511527532dd91f'),
'backend':('oldx-c2-backend-h2ah','42750adf84aab1f21bf4c501ba7a278f56adb0f0dd4b4838cd4a29af9c6c9bc5'),
'reader':('oldx-c2-kms-reader','be4f27df17060f8b6ce57b209744f7cf781c14f19471c2b55a6aed3225912259')}
ASSETS={'scripts/step05-a3v-post-build.py':'0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8',
'scripts/step05-a3v-managed-frontend-recovery-provenance.py':'fa3d0d2ddcd6a4aecb97f1fe33778a6817c11c495273829169d89e64cdb0d05c',
'deployment/four-role/a3v-google-hosted-worker-v1.pem':'f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877'}
APPROVAL='--a3z-verify-three-built-images-no-deploy'
def h(b): return hashlib.sha256(b).hexdigest()
def need(x,label):
    if not x: raise ValueError(label)
def fetch(path,pin):
    b=urllib.request.urlopen(ROOT+path,timeout=20).read(65537)
    need(0<len(b)<=65536 and h(b)==pin,'ASSET_PIN_MISMATCH'); return b
def names(role):
    n,d=ROLES[role]; repo=PREFIX+n; tag=repo+':'+TAG
    return (tag,repo,repo+'@sha256:'+d,'https://'+tag,'https://'+repo,'https://'+repo+'@sha256:'+d)
def subject_ok(subjects,role):
    if not isinstance(subjects,list) or len(subjects) not in (1,3): return False
    matched=[]
    for s in subjects:
        if not isinstance(s,dict): return False
        hits=[r for r,(_,d) in ROLES.items() if s.get('name') in names(r) and s.get('digest')=={'sha256':d}]
        if len(hits)!=1: return False
        matched+=hits
    return (matched==[role] if len(subjects)==1 else len(set(matched))==3)
def opt_ok(o,expected):
    if not isinstance(o,dict): return False
    pool=o.get('pool') or {}
    if not isinstance(pool,dict) or set(pool)-{'name','workerRelease','resolvedWorkerRelease'} or pool.get('name','')!='' or o.get('workerPool','')!='': return False
    if any(v not in ('','legacy') for v in (pool.get('workerRelease',''),pool.get('resolvedWorkerRelease',''),o.get('workerRelease',''),o.get('resolvedWorkerRelease',''))): return False
    return {k:v for k,v in o.items() if k not in ('pool','workerPool','workerRelease','resolvedWorkerRelease')}==expected
def step_ok(s,t,q):
    if not isinstance(s,list) or not isinstance(t,list) or len(s)!=len(t) or len(t)!=len(q): return False
    for x,y,z in zip(s,t,q):
        if {k:v for k,v in x.items() if k not in ('timing','pullTiming','status')}!=z: return False
        if y.get('status')!='SUCCESS' or x.get('status','SUCCESS')!='SUCCESS': return False
        for k in ('timing','pullTiming'):
            if k in x and x[k]!=y.get(k): return False
    return True
def deps_ok(deps,q):
    source=q['source']['gitSource']; uris=('git+'+source['url'],'git+'+source['url']+'.git')
    workers=set(s['name'] for s in q['steps']); seen=set(); git=0
    if not isinstance(deps,list): return False
    for e in deps:
        uri=e.get('uri'); digest=e.get('digest')
        if uri in uris:
            if digest not in ({'gitCommit':SRC},{'sha1':SRC}): return False
            git+=1; continue
        hits=[w for w in workers if uri in (w,w+'@sha256:'+w.rsplit('@sha256:',1)[1]) and digest=={'sha256':w.rsplit('@sha256:',1)[1]}]
        if len(hits)!=1 or hits[0] in seen: return False
        seen.add(hits[0])
    return git==1 and seen==workers
def signed_checks(s,q,t,p,role):
    checks={}
    def check(label,fn):
        try: checks[label]=bool(fn())
        except (KeyError,TypeError,ValueError,AttributeError,IndexError,p['Stop']): checks[label]=False
    def definition(): return s['predicate']['buildDefinition']
    def details(): return s['predicate']['runDetails']
    def ext(): return definition()['externalParameters']
    def config(): return p['decode'](p['decode_base64'](ext()['buildConfig']))
    check('SCHEMA',lambda:s['_type'] in ('https://in-toto.io/Statement/v0.1','https://in-toto.io/Statement/v1') and s['predicateType']==p['PREDICATE'])
    check('SUBJECT',lambda:subject_ok(s['subject'],role))
    check('BUILDER',lambda:details()['builder']['id']==p['BUILDER'] and definition()['buildType']==p['BUILD_TYPE'])
    check('JOB',lambda:details()['metadata']['invocationId'] in ['https://cloudbuild.googleapis.com/v1/projects/'+project+'/locations/asia-south1/builds/'+JOB for project in ('oldx-staging','38472235077')])
    check('MODE',lambda:'buildConfigSource' not in ext() and not ext().get('substitutions') and not definition().get('internalParameters',{}).get('triggerUri'))
    check('CONFIG',lambda:not(config().keys()-q.keys()-{'substitutions','sourceProvenance'}) and not config().get('substitutions') and all(config()[k]==q[k] for k in ('source','images','serviceAccount','timeout','queueTtl','tags') if k in config()))
    check('STEPS',lambda:step_ok(config()['steps'],t['steps'],q['steps']))
    check('OPTIONS',lambda:opt_ok(config()['options'],q['options']) and opt_ok(t['options'],q['options']))
    def resolved():
        a=config()['sourceProvenance']; b=t['sourceProvenance']; source=q['source']['gitSource']
        return all(isinstance(v,dict) and not(set(v)-{'resolvedGitSource','fileHashes'}) and v.get('resolvedGitSource')==source for v in (a,b)) and a.get('fileHashes',{})==b.get('fileHashes',{})
    check('RESOLVED',resolved)
    def source():
        x=ext().get('sourceToBuild'); source=q['source']['gitSource']; uris=('git+'+source['url'],'git+'+source['url']+'.git')
        return x is None or (set(x)<={'repository','ref','dir'} and x['repository'] in uris and x['ref']==SRC and x.get('dir','')=='')
    check('SOURCE',source)
    check('DEPENDENCIES',lambda:deps_ok(definition()['resolvedDependencies'],q))
    return checks
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'OWNER_SCOPE_REQUIRED')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'A3Z_EVIDENCE_ALREADY_EXISTS')
    with tempfile.TemporaryDirectory(prefix='a3z-policy-',dir='/root') as tmp:
        root=pathlib.Path(tmp)
        for path,pin in ASSETS.items():
            f=root/path; f.parent.mkdir(parents=True,exist_ok=True); f.write_bytes(fetch(REF+path,pin))
        p=runpy.run_path(str(root/'scripts/step05-a3v-post-build.py')); policy=p['load_policy']()
        key=p['pinned'](p['KEY'],p['KEY_SHA']); read=policy['bounded_read']; save=p['save']; decode=policy['decode']
        q=decode(fetch(RECIPE,RECIPE_PIN)); t=decode(read(OLD/'terminal.json',8*1024*1024,private=True)); receipt=decode(read(OLD/'build-summary.json',65536,private=True))
        expect=[{'role':r,'digest':'sha256:'+d,'tag':names(r)[0]} for r,(_,d) in ROLES.items()]
        need(receipt=={'job':JOB,'source':SRC,'requestSha256':RECIPE_PIN,'images':expect,'result':'BUILD_PUBLICATION_REPORTED','independentProvenanceVerified':False,'scansComplete':False,'productEnabled':False,'productionEnabled':False},'BUILD_RECEIPT_MISMATCH')
        need(t.get('id')==JOB and t.get('status')=='SUCCESS' and t.get('source')==q['source'] and t.get('serviceAccount')==q['serviceAccount'] and t.get('images')==q['images'] and q['images']==[x['tag'] for x in expect] and all(y.get('status')=='SUCCESS' for y in t['steps']),'TERMINAL_SCOPE')
        need({(x['name'],x['digest']) for x in t['results']['images']}=={(x['tag'],x['digest']) for x in expect} and len(t['results']['images'])==3,'TERMINAL_OUTPUTS')
        subs=[{'name':names(r)[3],'digest':{'sha256':d}} for r,(_,d) in ROLES.items()]
        need(all(subject_ok(subs,r) and subject_ok([subs[i]],r) for i,r in enumerate(ROLES)) and not subject_ok([subs[0]],'backend') and not subject_ok([subs[0]]*3,'mediator'),'SUBJECT_SELFTEST')
        print('A3Z_BUILD_RECEIPT_AND_LOCAL_GUARDS=PASS',flush=True)
        sdk,sdk_env,env,token=p['owner_tools'](lambda phase: print('A3Z_PREFLIGHT='+phase,flush=True))
        api=p['HTTP'](token.decode('ascii'))
        OUT.mkdir(mode=0o700)
        summaries=[]
        for role,(name,digest) in ROLES.items():
            work=OUT/role; work.mkdir(mode=0o700)
            try:
                ref=PREFIX+name+'@sha256:'+digest
                status,raw=api.get(p['REGISTRY'],'/v2/oldx-staging/oldx-staging-images/'+name+'/manifests/sha256:'+digest,accept=p['ACCEPT'])
                need(status==200 and h(raw)==digest,'RAW_MANIFEST_DIGEST')
                m=decode(raw); c=m['config']
                need(m.get('schemaVersion')==2 and m.get('mediaType') in policy['MANIFEST_TYPES'] and 'manifests' not in m and re.fullmatch('sha256:[a-f0-9]{64}',c['digest']) and type(c['size']) is int and 0<c['size']<=262144,'DIRECT_CHILD_DESCRIPTOR')
                save(work/'manifest.json',raw)
                bundle=p['evidence_call']([*sdk,'artifacts','docker','images','describe',ref,'--show-provenance','--format=json'],sdk_env,work/'provenance.json',90)
                statement=policy['authenticated_statement'](decode(bundle),key)
                checks=signed_checks(statement,q,t,policy,role)
                info={'role':role,'digest':'sha256:'+digest,'job':JOB,'manifestSha256':h(raw),'configDigest':c['digest'],'envelopeSha256':h(bundle),'checks':checks}
                save(work/'signed-checks.json',json.dumps(info,sort_keys=True).encode())
                failed=[k for k,v in checks.items() if not v]
                need(not failed,'SIGNED_FAILED_'+ '_'.join(failed))
                save(work/'signed-verified.json',json.dumps(info,sort_keys=True).encode())
                print('A3Z_'+role.upper()+'_SIGNED=PASS',flush=True)
                summaries.append({'role':role,'result':'PASS'})
            except Exception as e:
                label=str(e); label=label if re.fullmatch('[A-Z][A-Z0-9_]{2,200}',label) else 'EVIDENCE_UNAVAILABLE'
                print('A3Z_'+role.upper()+'_SIGNED=HOLD_'+label,flush=True)
                summaries.append({'role':role,'result':'HOLD','reason':label})
        save(OUT/'summary.json',json.dumps({'job':JOB,'results':summaries,'builds':0,'deployments':0,'scans':0},sort_keys=True).encode())
        ok=all(x['result']=='PASS' for x in summaries)
        print('A3Z_SIGNED_BATCH='+('PASS_3_OF_3' if ok else 'HOLD')+'; CUSTODY_AND_SCANS_PENDING; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
        return 0 if ok else 1
if __name__=='__main__':
    try: sys.exit(main())
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A3Z_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
