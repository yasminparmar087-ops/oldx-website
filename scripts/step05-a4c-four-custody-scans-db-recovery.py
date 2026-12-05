#!/usr/bin/env python3
"""A4C custody and first scans only, four signed children, never rebuild or deploy."""
import base64,hashlib,json,os,pathlib,re,resource,runpy,shutil,subprocess,sys,tempfile,urllib.request
from datetime import datetime,timezone,timedelta
P=pathlib.Path('/root/.local/state')
SIGNED=P/'oldx-a4c-four-signed-recovery-20261205'
OUT=P/'oldx-a4c-four-custody-scans-20261205'
RAW=P/'oldx-a3v-raw-config-custody-20261205'
ROOT='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/'
POST='c404b3eb96f0d9b2336687977768ad331c9e47d0/scripts/step05-a3v-post-build.py'
POSTPIN='0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8'
SIGNED_SCRIPT='47691fbfbf522f7652ed732898d7728fafe84054/scripts/step05-a4c-four-signed-recovery.py'
SIGNED_PIN='78aeefab3af7f6bae7433c9efaab33161f9f68a5f6f974ca989aec5074827eee'
BUILD_SCRIPT='96990770f239c7e1f13852d81b80adf0dc956600/scripts/step05-a4b-managed-four-role-once.py'
BUILD_PIN='2e66d1fd78bb61900377fbe73814411587b774e32c26d8092a8add9b6158515e'
BASE_MAN='sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'
BASE_CFG='sha256:547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563'
SERVER='7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d'
CHECKS={'SCHEMA','SUBJECT','BUILDER','JOB','MODE','CONFIG','STEPS','OPTIONS','RESOLVED','SOURCE','DEPENDENCIES'}
MIB=1024*1024
LIMIT=64*MIB
CACHE=2*1024*MIB
DB_LIMIT=8*1024*MIB
DB_WORK=P/'oldx-a4c-grype-db-recovery-20261205'
APPROVAL='--a4c-four-custody-scans-db-recovery-only'
def h(b): return hashlib.sha256(b).hexdigest()
def need(x,label):
    if not x: raise ValueError(label)
def fetch(path,pin):
    b=urllib.request.urlopen(ROOT+path,timeout=20).read(65537)
    need(0<len(b)<=65536 and h(b)==pin,'ASSET_PIN'); return b
def module(path,pin):
    n={'__name__':'_pinned'}; exec(compile(fetch(path,pin),'pinned','exec'),n); return n
def cap(size): resource.setrlimit(resource.RLIMIT_FSIZE,(size,size))
def fdigest(path):
    with path.open('rb') as f: return 'sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
def private(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        import stat
        s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=limit,'PRIVATE_EVIDENCE')
        b=f.read(limit+1); need(len(b)==s.st_size,'EVIDENCE_SIZE'); return b
def receipt_ok(r,role,digest,job,manifest,bundle):
    return r.get('role')==role and r.get('digest')=='sha256:'+digest and r.get('job')==job and r.get('manifestSha256')==h(manifest)==digest and r.get('envelopeSha256')==h(bundle) and set(r.get('checks',{}))==CHECKS and all(v is True for v in r['checks'].values()) and r.get('configDigest')==json.loads(manifest)['config']['digest']
def config_ok(m,c,base_m,base_c,role):
    a=json.loads(m); x=json.loads(c); y=json.loads(base_c); bm=json.loads(base_m); rt=x['config']
    return a['config']['digest']=='sha256:'+h(c) and a['config']['size']==len(c) and (x['os'],x['architecture'])==('linux','amd64') and len(x['rootfs']['diff_ids'])>len(y['rootfs']['diff_ids']) and x['rootfs']['diff_ids'][:len(y['rootfs']['diff_ids'])]==y['rootfs']['diff_ids'] and [v['digest'] for v in a['layers'][:len(bm['layers'])]]==[v['digest'] for v in bm['layers']] and rt['User']=='65532:65532' and rt['Entrypoint']==['/nodejs/bin/node'] and rt['Cmd']==['functions/staging-marketplace/four-role/'+role+'.mjs'] and [v for v in rt['Env'] if v.startswith('OLDX_H2AH_ENABLED=')]==['OLDX_H2AH_ENABLED=false']
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'OWNER_SCOPE')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'SCAN_BATCH_ALREADY_EXISTS')
    s=module(SIGNED_SCRIPT,SIGNED_PIN); build=module(BUILD_SCRIPT,BUILD_PIN)
    roles=s['ROLES']; pins=build['PINS']; job=s['JOB']; source=s['SRC']
    summary=json.loads(private(SIGNED/'summary.json',65536))
    need(summary=={'job':job,'results':[{'role':r,'result':'PASS'} for r in roles],'builds':0,'deployments':0,'scans':0},'SIGNED_BATCH_NOT_PASS')
    records={}
    for role,(name,digest) in roles.items():
        w=SIGNED/role; m=private(w/'manifest.json',262144); b=private(w/'provenance.json',LIMIT); r=json.loads(private(w/'signed-verified.json',65536))
        need(receipt_ok(r,role,digest,job,m,b),'SIGNED_RECEIPT_BINDING')
        records[role]=(m,r)
    bm=private(RAW/'base-manifest.json',262144); bc=private(RAW/'base-config.json',262144)
    need('sha256:'+h(bm)==BASE_MAN and 'sha256:'+h(bc)==BASE_CFG and json.loads(bm)['config']['digest']==BASE_CFG and json.loads(bm)['config']['size']==len(bc),'RETAINED_BASE_PIN')
    print('A4C_RETAINED_SIGNED_AND_BASE=PASS',flush=True)
    with tempfile.TemporaryDirectory(prefix='a4c-scan-tools-',dir='/root') as tmp:
        root=pathlib.Path(tmp); f=root/'scripts/step05-a3v-post-build.py'; f.parent.mkdir(); f.write_bytes(fetch(POST,POSTPIN))
        p=runpy.run_path(str(f)); capture=p['capture']; save=p['save']; decode=p['decode']
        sdk,se,env,token=p['owner_tools'](lambda phase:print('A4C_SCAN_PREFLIGHT='+phase,flush=True))
        def diagnostics(label,argv,localenv,timeout,work=None,file_limit=LIMIT):
            if work is None: work=root
            out=work/(label+'.stdout'); err=work/(label+'.stderr')
            with out.open('xb') as o,err.open('xb') as e:
                try:
                    rc=subprocess.run(argv,env=localenv,stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=timeout,preexec_fn=lambda:cap(file_limit)).returncode
                except subprocess.TimeoutExpired:
                    print('A4C_TOOL='+label+' ERROR=TIMEOUT',flush=True)
                    raise ValueError(label.upper().replace('-','_')+'_TIMEOUT') from None
                finally:
                    for f in (o,e): f.flush(); os.fsync(f.fileno())
            with err.open('rb') as f: msg=f.read(65536).decode('utf-8','replace').lower()
            hints=[x for x in ('deadline','timeout','timed out','permission denied','unauthenticated','unauthorized','forbidden','not found','connection reset','network is unreachable','temporary failure','certificate','no space left','file too large','too many requests','429','503','502','unexpected eof') if x in msg]
            print('A4C_TOOL='+label+' EXIT='+str(rc)+' HINTS='+(','.join(hints) or 'NONE'),flush=True)
            need(rc==0,label.upper().replace('-','_')+'_FAILED')
        db=decode(capture([str(p['GRYPE']),'db','status','-o','json'],env,180))
        built=db.get('built','')
        try: fresh=db.get('valid') is True and timedelta(0)<=datetime.now(timezone.utc)-datetime.fromisoformat(built.replace('Z','+00:00'))<=timedelta(hours=24)
        except (ValueError,TypeError,AttributeError): fresh=False
        if not fresh:
            print('A4C_GRYPE_DB_REFRESH=ONE_ATTEMPT',flush=True)
            need(not os.path.lexists(DB_WORK),'DB_RECOVERY_ALREADY_EXISTS_NO_RETRY')
            need(shutil.disk_usage(P).free>=20*1024*MIB,'DB_RECOVERY_DISK_CAPACITY')
            soft,hard=resource.getrlimit(resource.RLIMIT_FSIZE)
            need(hard==resource.RLIM_INFINITY or hard>=DB_LIMIT,'INHERITED_DB_FILE_LIMIT')
            DB_WORK.mkdir(mode=0o700)
            (DB_WORK/'cache').mkdir(mode=0o700)
            (DB_WORK/'tmp').mkdir(mode=0o700)
            env={**env,'GRYPE_DB_CACHE_DIR':str(DB_WORK/'cache'),'TMPDIR':str(DB_WORK/'tmp'),'GRYPE_DB_VALIDATE_BY_HASH_ON_START':'true','GRYPE_DB_VALIDATE_AGE':'true','GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT':'15m'}
            print('A4C_DB_FILE_LIMIT_MIB='+str(DB_LIMIT//MIB),flush=True)
            diagnostics('db-refresh',[str(p['GRYPE']),'db','update'],env,1200,DB_WORK,DB_LIMIT)
            db=decode(capture([str(p['GRYPE']),'db','status','-o','json'],env,180))
            save(DB_WORK/'db-status.json',json.dumps(db,sort_keys=True).encode())
            need(db.get('valid') is True,'UPDATED_GRYPE_DB_INVALID')
        need(db.get('valid') is True,'GRYPE_DB_INVALID')
        db=p['db_metadata'](db,datetime.now(timezone.utc))
        print('A4C_GRYPE_DB_BUILT='+db[0].isoformat(),flush=True)
        need(db[0]>=datetime(2026,12,4,tzinfo=timezone.utc) and datetime.now(timezone.utc)-db[0]<=timedelta(hours=48),'DB_RECENCY_TARGET_NOT_MET')
        ctr=shutil.which('ctr',path=env['PATH']); need(ctr is not None,'CTR_UNAVAILABLE')
        socklist=['/var/run/docker/containerd/containerd.sock','/run/containerd/containerd.sock']
        docker=p['DOCKER']; dockerroot=pathlib.Path(capture([docker,'info','--format','{{.DockerRootDir}}'],env,20).decode().strip())
        need(dockerroot.is_absolute() and dockerroot.is_dir(),'DOCKER_STORAGE_UNKNOWN')
        OUT.mkdir(mode=0o700)
        def evidence(work,name,val): save(work/(name+'.json'),json.dumps(val,sort_keys=True).encode())
        def inspect(ref,md,cd):
            imgs=decode(capture([docker,'image','inspect',ref],env,20))
            need(len(imgs)==1 and ref in imgs[0].get('RepoDigests',[]) and imgs[0].get('Id') in (md,cd) and (imgs[0].get('Os'),imgs[0].get('Architecture'))==('linux','amd64'),'LOCAL_IMAGE_IDENTITY')
            return imgs[0]['Id']
        def scan_cmd(argv,out,err,limit,localenv):
            with out.open('xb') as o,err.open('xb') as e:
                rc=subprocess.run(argv,env=localenv,stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=600,preexec_fn=lambda:cap(limit)).returncode
                o.flush(); os.fsync(o.fileno()); e.flush(); os.fsync(e.fileno())
            if rc!=0:
                with err.open('rb') as f: msg=f.read(4096).decode('utf-8','replace').lower()
                print('A4C_SCANNER_EXIT='+str(rc)+' HINTS='+','.join(x for x in ('file too large','no space left','out of memory','database','permission denied','error') if x in msg),flush=True)
            need(rc==0 and 0<out.stat().st_size<=LIMIT and err.stat().st_size<=LIMIT,'SCAN_OUTPUT_UNAVAILABLE')
            return out.read_bytes()
        def one(role,work):
            name,digest=roles[role]; md='sha256:'+digest; ref=s['PREFIX']+name+'@'+md; m,r=records[role]; man=decode(m); cd=r['configDigest']
            ds=[man['config'],*man['layers']]
            need(0<len(ds)<=128 and all(re.fullmatch('sha256:[a-f0-9]{64}',v['digest']) and type(v['size']) is int and 0<v['size']<=1024*MIB for v in ds),'LAYER_DESCRIPTOR')
            total=sum(v['size'] for v in ds)
            need(total<=2*1024*MIB and shutil.disk_usage(P).free>=total+2*CACHE and shutil.disk_usage(dockerroot).free>=total+2*1024*MIB,'LOCAL_CAPACITY')
            if P.stat().st_dev==dockerroot.stat().st_dev:
                need(shutil.disk_usage(P).free>=2*total+2*CACHE+1024*MIB,'SHARED_DISK_CAPACITY')
            print('A4C_'+role.upper()+'_PHASE=PULL_EXACT_IF_MISSING',flush=True)
            probe=subprocess.run([docker,'image','inspect',ref],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            if probe.returncode!=0:
                # Refresh owner token only, no other authentication or permission change.
                tok=capture([*sdk,'auth','print-access-token'],se,45).strip()
                need(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,8192}={0,2}',tok),'OWNER_AUTH')
                with tempfile.TemporaryDirectory(prefix='a4c-private-registry-',dir='/root') as temp:
                    auth=base64.b64encode(b'oauth2accesstoken:'+tok).decode('ascii')
                    save(pathlib.Path(temp)/'config.json',json.dumps({'auths':{p['REGISTRY']:{'auth':auth}}}).encode())
                    diagnostics('image-pull',[docker,'pull','--platform=linux/amd64',ref],{**env,'DOCKER_CONFIG':temp},900,work)
                    del tok,auth
            iid=inspect(ref,md,cd)
            print('A4C_'+role.upper()+'_LOCAL_IMAGE=PASS',flush=True)
            print('A4C_'+role.upper()+'_PHASE=RAW_CONFIG',flush=True)
            cmd=None
            for sock in socklist:
                if not pathlib.Path(sock).exists(): continue
                a=[ctr,'--address',sock,'--namespace','moby','content','get']
                z=subprocess.run(a+[md],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
                if z.returncode==0 and z.stdout==m: cmd=a; break
            need(cmd is not None,'EXACT_CONTAINERD_CONTENT_UNAVAILABLE')
            c=capture(cmd+[cd],env,20); need(config_ok(m,c,bm,bc,role),'RAW_CONFIG_RUNTIME_BASE')
            save(work/'config.json',c)
            print('A4C_'+role.upper()+'_RAW_CONFIG=PASS',flush=True)
            local={**env,'DOCKER_CONFIG':str(root/'empty-docker')}; (root/'empty-docker').mkdir(exist_ok=True)
            print('A4C_'+role.upper()+'_PHASE=PACKAGED_SOURCE',flush=True)
            cid=capture([docker,'create','--pull=never','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',ref],local,30).strip().decode()
            need(re.fullmatch('[a-f0-9]{64}',cid),'CONTAINER_ID')
            try:
                info=decode(capture([docker,'container','inspect',cid],local,20))
                need(len(info)==1 and info[0].get('Id')==cid and info[0].get('Image')==iid and info[0].get('Config',{}).get('Image')==ref and info[0].get('State',{}).get('Status')=='created','CUSTODY_CONTAINER_IDENTITY')
                files=[('functions/staging-marketplace/four-role/server.mjs','server.mjs'),('deployment/four-role/source-provenance.json','context.json')]
                if role in ('mediator','backend'):
                    files.extend([('node_modules/websocket-driver/package.json','websocket-driver.json'),('node_modules/websocket-extensions/package.json','websocket-extensions.json')])
                for rel,label in files:
                    dest=work/label; capture([docker,'cp',cid+':/app/'+rel,str(dest)],local,30)
                    need(dest.is_file() and not dest.is_symlink() and 0<dest.stat().st_size<=262144,'PACKAGED_FILE')
                    dest.chmod(0o600)
            finally:
                need(capture([docker,'rm',cid],local,30).strip().decode()==cid,'CUSTODY_CLEANUP')
            if role in ('mediator','backend'):
                for package,version in (('websocket-driver','0.8.3'),('websocket-extensions','0.3.0')):
                    installed=decode(private(work/(package+'.json'),262144))
                    need(installed.get('name')==package and installed.get('version')==version,'PATCHED_PACKAGE_VERSION')
                print('A4C_'+role.upper()+'_INSTALLED_WEBSOCKET=0.8.3_EXTENSIONS_0.3.0',flush=True)
            context=private(work/'context.json',262144); server=private(work/'server.mjs',262144); prov=decode(context); inputs=prov['inputs']; inv=''.join(v+'  '+k+'\n' for k,v in sorted(inputs.items())).encode()
            need(h(context)==pins[role][0] and h(inv)==pins[role][1] and h(server)==SERVER and prov['v']==1 and prov['role']==role and prov['sourceRevision']==source and len(inputs)==95 and prov['files']['functions/staging-marketplace/four-role/server.mjs']==SERVER and inputs['functions/staging-marketplace/four-role/server.mjs']==SERVER,'PACKAGED_SOURCE_PIN')
            evidence(work,'custody-verified',{'digest':md,'configDigest':cd,'sourceRevision':source,'contextSha256':h(context),'inventorySha256':h(inv),'baseConfigDigest':BASE_CFG})
            print('A4C_'+role.upper()+'_SOURCE_CUSTODY=PASS',flush=True)
            with tempfile.TemporaryDirectory(prefix='a4c-oci-'+role+'-',dir=P) as temp:
                layout=pathlib.Path(temp); blobs=layout/'blobs/sha256'; blobs.mkdir(parents=True)
                (blobs/digest).write_bytes(m); (blobs/cd[7:]).write_bytes(c)
                for d in ds:
                    dest=blobs/d['digest'][7:]
                    if not dest.exists():
                        with dest.open('xb') as o:
                            rc=subprocess.run(cmd+[d['digest']],env=env,stdin=subprocess.DEVNULL,stdout=o,stderr=subprocess.DEVNULL,timeout=240,preexec_fn=lambda:cap(d['size'])).returncode
                        need(rc==0,'LAYER_CONTENT_READ')
                    need(dest.stat().st_size==d['size'] and fdigest(dest)==d['digest'],'LAYER_CONTENT_DIGEST')
                (layout/'oci-layout').write_text(json.dumps({'imageLayoutVersion':'1.0.0'}))
                (layout/'index.json').write_text(json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[{'mediaType':man['mediaType'],'digest':md,'size':len(m),'platform':{'os':'linux','architecture':'amd64'}}]}))
                evidence(work,'oci-verified',{'digest':md,'configDigest':cd,'layers':len(man['layers']),'bytes':total})
                print('A4C_'+role.upper()+'_OCI_LAYERS=PASS',flush=True)
                scratch=layout/'scanner-tmp'; scratch.mkdir(mode=0o700)
                need(shutil.disk_usage(P).free>=2*CACHE,'SCANNER_CAPACITY')
                sbom=scan_cmd([str(p['SYFT']),'scan','oci-dir:'+str(layout),'--scope','squashed','-o','syft-json'],work/'image.syft.json',work/'syft.stderr',CACHE,{**local,'TMPDIR':str(scratch)})
                def verify_sbom(data,reference,config_id):
                    x=decode(data); meta=x.get('source',{}).get('metadata',{})
                    need(isinstance(x.get('artifacts'),list) and len(x['artifacts'])>0 and x.get('descriptor',{}).get('version')=='1.57.1' and meta.get('imageID') in (md,cd) and (meta.get('os'),meta.get('architecture'))==('linux','amd64'),'SBOM_IDENTITY')
                    if meta.get('config') is not None: need(p['pinned_sbom_config'](meta,cd),'SBOM_CONFIG')
                    return len(x['artifacts'])
                verify_sbom(sbom,ref,cd)
                artifacts=decode(sbom)['artifacts']
                found={name:sorted(set(a.get('version','') for a in artifacts if a.get('name')==name and a.get('type')=='npm')) for name in ('websocket-driver','websocket-extensions')}
                expected={'websocket-driver':['0.8.3'],'websocket-extensions':['0.3.0']} if role in ('mediator','backend') else {'websocket-driver':[],'websocket-extensions':[]}
                evidence(work,'sbom-verified',{'digest':md,'sha256':h(sbom),'websocketVersions':found,'expectedVersions':expected,'versionMatch':found==expected})
                print('A4C_'+role.upper()+'_SBOM_WEBSOCKET='+json.dumps(found,sort_keys=True),flush=True)
                print('A4C_'+role.upper()+'_SBOM=PASS',flush=True)
            scan=scan_cmd([str(p['GRYPE']),'sbom:'+str(work/'image.syft.json'),'-o','json'],work/'image.grype.json',work/'grype.stderr',LIMIT,local)
            need(private(work/'image.syft.json',LIMIT)==sbom,'SBOM_CHANGED')
            p['scan_summary'].__globals__['verify_sbom']=verify_sbom
            result=p['scan_summary'](sbom,scan,ref,cd,db)
            relevant=[{'id':x['vulnerability'].get('id'),'severity':x['vulnerability'].get('severity'),'package':x['artifact'].get('name'),'version':x['artifact'].get('version'),'fix':x['vulnerability'].get('fix',{})} for x in decode(scan)['matches'] if x['vulnerability'].get('severity')=='Critical' or x['artifact'].get('name') in ('websocket-driver','websocket-extensions')]
            evidence(work,'critical-and-websocket-findings',relevant)
            row={'role':role,'digest':md,'websocketVersions':found,'websocketVersionMatch':found==expected,'criticalOrWebsocketMatches':len(relevant),**result}
            evidence(work,'scan-summary',row)
            print('A4C_'+role.upper()+'_SCAN='+json.dumps(row,sort_keys=True),flush=True)
            return {'role':role,'result':'PASS' if found==expected else 'HOLD','securityAcceptance':False,**row}
        results=[]
        for role in roles:
            work=OUT/role; work.mkdir(mode=0o700)
            try: results.append(one(role,work))
            except Exception as e:
                reason=str(e); reason=reason if re.fullmatch('[A-Z][A-Z0-9_]{2,120}',reason) else 'LOCAL_OR_TOOL_EVIDENCE_UNAVAILABLE'
                print('A4C_'+role.upper()+'_HOLD='+reason,flush=True)
                results.append({'role':role,'result':'HOLD','reason':reason})
        evidence(OUT,'summary',{'results':results,'builds':0,'deployments':0,'securityAcceptance':False})
        ok=all(r['result']=='PASS' for r in results)
        print('A4C_CUSTODY_SCAN_BATCH='+('PASS_4_OF_4' if ok else 'HOLD')+'; SECURITY_ACCEPTANCE_PENDING; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
        return 0 if ok else 1
if __name__=='__main__':
    try: sys.exit(main())
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A4C_SCAN_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,120}',s) else 'LOCAL_OR_API_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
