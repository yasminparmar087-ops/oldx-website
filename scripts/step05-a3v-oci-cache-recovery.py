#!/usr/bin/env python3
"""Scan the exact retained A3V image through a verified local OCI layout."""
import hashlib,json,os,pathlib,re,resource,runpy,shutil,subprocess,sys,tempfile,urllib.request
from datetime import datetime,timezone
P=pathlib.Path('/root/.local/state')
RAW=P/'oldx-a3v-raw-config-custody-20261205'
PRE=P/'oldx-a3v-first-scan-20261205'
FAILED=P/'oldx-a3v-oci-scan-20261205'
OUT=P/'oldx-a3v-oci-cache-recovery-20261205'
MIB=1024*1024
CACHE_FILE_LIMIT=1024*MIB
REPORT_LIMIT=64*MIB
G='sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'
BASE='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/c404b3eb96f0d9b2336687977768ad331c9e47d0/'
PINS={'step05-a3v-post-build.py':'0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8','step05-a3v-post-build-report.py':'e20804fd1d5329fc18704a6796754a5bd404cdc3075c259b9569772ed29adf92','bajuto-task36-report.py':'c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b'}
def h(b): return hashlib.sha256(b).hexdigest()
def need(ok,label):
    if not ok: raise RuntimeError(label)
def read(p):
    need(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode&0o077 and 0<p.stat().st_size<=262144,'PRIVATE_RECEIPT_UNVERIFIED')
    return p.read_bytes()
def digest_file(path):
    with path.open('rb') as f: return 'sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
def cap(size):
    resource.setrlimit(resource.RLIMIT_FSIZE,(size,size))
def execute():
    need(os.geteuid()==0,'OWNER_ROOT_REQUIRED'); os.umask(0o077); os.chdir('/')
    m=read(RAW/'gateway-manifest.json'); c=read(RAW/'gateway-config.json'); cd='sha256:'+h(c); manifest=json.loads(m)
    receipt=json.loads(read(PRE/'custody-verified.json')); report=json.loads(read(PRE/'sanitized-report.json'))
    need(receipt['digest']==G and receipt['config']==cd and 'sha256:'+h(m)==G and manifest['config']['digest']==cd and manifest['config']['size']==len(c),'CUSTODY_BINDING')
    need(report['phase']=='SYFT_SBOM' and report['reason']=='PRIVATE_EVIDENCE_COMMAND_FAILED' and report['status']=='HOLD' and not (PRE/'gateway.grype.json').exists(),'PRIOR_SCAN_STATE')
    need(not OUT.exists() and not OUT.is_symlink(),'NEW_SCAN_ALREADY_EXISTS')
    failed=json.loads(read(FAILED/'sanitized-report.json')); proof=json.loads(read(FAILED/'oci-verified.json'))
    need(failed['phase']=='SYFT_SBOM' and failed['status']=='HOLD' and failed['reason']=='EVIDENCE_UNAVAILABLE' and proof['digest']==G and proof['config']==cd and (FAILED/'gateway.syft.json').stat().st_size==0 and not (FAILED/'gateway.grype.json').exists() and b'file too large' in read(FAILED/'syft.stderr'),'CACHE_FAILURE_NOT_PROVEN')
    descriptors=[manifest['config'],*manifest['layers']]
    need(0<len(descriptors)<=128 and all(re.fullmatch('sha256:[a-f0-9]{64}',d['digest']) and type(d['size']) is int and 0<d['size']<=512*1024*1024 for d in descriptors),'DESCRIPTOR_SHAPE')
    total=sum(d['size'] for d in descriptors)
    need(total<=768*1024*1024 and shutil.disk_usage(P).free>=total+2*1024*MIB,'LOCAL_CAPACITY')
    with tempfile.TemporaryDirectory(prefix='a3v-oci-policy-',dir='/root') as tmp:
        root=pathlib.Path(tmp); (root/'scripts').mkdir()
        for name,sha in PINS.items():
            b=urllib.request.urlopen(BASE+'scripts/'+name,timeout=20).read(65537); need(len(b)<=65536 and h(b)==sha,'POLICY_PIN'); (root/'scripts'/name).write_bytes(b)
        p=runpy.run_path(str(root/'scripts/step05-a3v-post-build.py'))
        env=p['environment'](p['CONFIG'])[1]
        env['DOCKER_CONFIG']=str(root/'empty-docker'); (root/'empty-docker').mkdir()
        for key,sha in (('SYFT','SYFT_SHA'),('GRYPE','GRYPE_SHA')):
            need(p['protected'](p[key]) and os.access(p[key],os.X_OK),'SCANNER_PATH'); p['pinned'](p[key],p[sha],128*1024*1024)
        db=p['decode'](p['capture']([str(p['GRYPE']),'db','status','-o','json'],env,180)); need(db.get('valid') is True,'EXISTING_GRYPE_DB_INVALID'); db=p['db_metadata'](db,datetime.now(timezone.utc))
        ctr=shutil.which('ctr',path=env['PATH']); need(ctr is not None,'CTR_UNAVAILABLE')
        sockets=['/var/run/docker/containerd/containerd.sock','/run/containerd/containerd.sock']; cmd=None
        for sock in sockets:
            if not pathlib.Path(sock).exists(): continue
            a=[ctr,'--address',sock,'--namespace','moby','content','get']
            result=subprocess.run(a+[G],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
            if result.returncode==0 and result.stdout==m: cmd=a; break
        need(cmd is not None,'LOCAL_CONTENT_STORE_UNAVAILABLE')
        def scan_cmd(args,path,err):
            limit=CACHE_FILE_LIMIT if args[0]==str(p['SYFT']) else REPORT_LIMIT
            need(shutil.disk_usage(P).free>=2*limit,'SCANNER_CACHE_CAPACITY')
            print('SCANNER_FILE_LIMIT_MIB='+str(limit//MIB),flush=True)
            with path.open('xb') as o,err.open('xb') as e:
                rc=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,stdout=o,stderr=e,timeout=600,preexec_fn=lambda:cap(limit)).returncode
                o.flush(); os.fsync(o.fileno()); e.flush(); os.fsync(e.fileno())
            if rc!=0:
                print('SCANNER_EXIT='+str(rc)+' STDERR_BYTES='+str(err.stat().st_size),flush=True)
                with err.open('rb') as f: msg=f.read(4096).decode('utf-8','replace').lower()
                hints=[x for x in ('no space left','permission denied','unknown flag','unsupported','failed to load','not found','invalid','out of memory','database','unable to','file too large','error') if x in msg]
                print('SCANNER_ERROR_HINTS='+','.join(hints),flush=True)
            if not (rc==0 and 0<path.stat().st_size<=REPORT_LIMIT and err.stat().st_size<=REPORT_LIMIT): raise p['Stop']('SCANNER_COMMAND_FAILED')
            return path.read_bytes()
        def verify_sbom(s,ref,config):
            o=p['decode'](s); src=o.get('source',{}).get('metadata',{})
            need(isinstance(o.get('artifacts'),list) and len(o['artifacts'])>0 and o.get('descriptor',{}).get('version')=='1.57.1','SBOM_SCHEMA')
            need(src.get('imageID') in (G,cd) and (src.get('os'),src.get('architecture'))==('linux','amd64'),'SBOM_IDENTITY')
            if src.get('config') is not None: need(p['pinned_sbom_config'](src,cd),'SBOM_CONFIG')
            return len(o['artifacts'])
        def run(work,phase):
            phase('OCI_CONTENT')
            with tempfile.TemporaryDirectory(prefix='a3v-verified-oci-',dir=P) as temp:
                layout=pathlib.Path(temp); blobs=layout/'blobs/sha256'; blobs.mkdir(parents=True)
                (blobs/G[7:]).write_bytes(m); (blobs/cd[7:]).write_bytes(c)
                for d in descriptors:
                    target=blobs/d['digest'][7:]
                    if not target.exists():
                        with target.open('xb') as f:
                            rc=subprocess.run(cmd+[d['digest']],env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,timeout=180,preexec_fn=lambda:cap(d['size'])).returncode
                        need(rc==0,'CONTENT_LAYER_READ_FAILED')
                    need(target.stat().st_size==d['size'] and digest_file(target)==d['digest'],'CONTENT_LAYER_DIGEST_MISMATCH')
                (layout/'oci-layout').write_text(json.dumps({'imageLayoutVersion':'1.0.0'}))
                (layout/'index.json').write_text(json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[{'mediaType':manifest['mediaType'],'digest':G,'size':len(m),'platform':{'os':'linux','architecture':'amd64'}}]}))
                p['evidence'](work,'oci-verified',{'digest':G,'config':cd,'layers':len(manifest['layers']),'bytes':total})
                print('A3V_OCI_EXACT_LAYERS=PASS',flush=True)
                phase('SYFT_SBOM')
                cache=layout/'scanner-tmp'; cache.mkdir(mode=0o700); env['TMPDIR']=str(cache)
                sbom=scan_cmd([str(p['SYFT']),'scan','oci-dir:'+str(layout),'--scope','squashed','-o','syft-json'],work/'gateway.syft.json',work/'syft.stderr')
                verify_sbom(sbom,'',cd)
                p['evidence'](work,'sbom-verified',{'digest':G,'sbomSha256':h(sbom)})
                print('A3V_SYFT_SBOM=PASS',flush=True)
            env.pop('TMPDIR',None)
            phase('GRYPE_SCAN')
            scan=scan_cmd([str(p['GRYPE']),'sbom:'+str(work/'gateway.syft.json'),'-o','json'],work/'gateway.grype.json',work/'grype.stderr')
            need((work/'gateway.syft.json').read_bytes()==sbom,'SBOM_CHANGED')
            p['scan_summary'].__globals__['verify_sbom']=verify_sbom
            summary=p['scan_summary'](sbom,scan,'',cd,db)
            p['evidence'](work,'scan-summary',{'digest':G,**summary}); return summary
        return p['main'](state=OUT,verify=run)
if __name__=='__main__':
    try: sys.exit(execute())
    except (Exception,KeyboardInterrupt) as e:
        reason=str(e); print('A3V_OCI_SCAN_STOP='+ (reason if re.fullmatch('[A-Z][A-Z0-9_]{2,79}',reason) else 'LOCAL_EVIDENCE_UNAVAILABLE')); sys.exit(1)
