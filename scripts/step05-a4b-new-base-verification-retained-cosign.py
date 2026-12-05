#!/usr/bin/env python3
"""A4B: verify observed public Distroless child, inspect packages without executing it."""
import hashlib,io,json,os,pathlib,re,shutil,subprocess,sys,tarfile,tempfile
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a4b-new-base-verification-20261205'
CONTEXT=P/'oldx-a4b-context-preflight-20261205/context-pins.json'
DIGEST='sha256:f9f75f48618a01ccf6871e0781f0381700b974943d703f17b26dec3dd6cec51f'
OLD='sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'
REF='gcr.io/distroless/nodejs24-debian13@'+DIGEST
SOURCE='f696ca0ed451da2b2341fa91f4052d03e95167ae'
ISSUER='https://accounts.google.com'
IDENTITY='keyless@distroless.iam.gserviceaccount.com'
def need(ok,label):
    if not ok: raise ValueError(label)
def save(path,data):
    with path.open('xb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
def main():
    need(os.geteuid()==0 and sys.argv[1:]==['--a4b-public-base-verification-only'],'SCOPE')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'EVIDENCE_EXISTS_NO_REPLAY')
    need(CONTEXT.is_file() and not CONTEXT.is_symlink() and CONTEXT.stat().st_size<=65536,'CONTEXT_RECEIPT')
    c=json.loads(CONTEXT.read_bytes())
    need(c.get('sourceRevision')==SOURCE and [r.get('role') for r in c['rows']]==['mediator','backend','reader','gateway'] and c.get('baseProbe')=={'status':'NEW_CHILD_UNVERIFIED','observedChild':DIGEST,'pinnedChild':OLD},'CONTEXT_BINDING')
    candidates=('/mnt/d/OLDX/G2/cosign-v3.1.4-pinned-a1/cosign','/mnt/d/OLDX/G2/c3-cosign-v3.1.4/cosign-linux-amd64')
    cosign=next((x for x in candidates if pathlib.Path(x).is_file() and os.access(x,os.X_OK)),None)
    need(cosign is not None,'RETAINED_COSIGN_PATH_UNAVAILABLE')
    print('A4B_RETAINED_COSIGN='+cosign,flush=True)
    OUT.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='a4b-public-',dir='/root') as tmp:
        env={'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':tmp,'DOCKER_CONFIG':tmp,'DOCKER_HOST':'unix:///var/run/docker.sock','LC_ALL':'C'}
        def run(label,args,timeout=60,limit=8*1024*1024):
            r=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
            if r.returncode:
                print(label+'_EXIT='+str(r.returncode),flush=True)
                print(label+'_ERROR='+r.stderr.decode('utf-8','replace')[-1000:],flush=True)
                raise ValueError(label+'_FAILED')
            need(len(r.stdout)<=limit,label+'_OUTPUT_CAP')
            return r.stdout
        v=run('COSIGN_VERSION',[cosign,'version'],30)
        save(OUT/'cosign-version.txt',v)
        raw=run('COSIGN_VERIFY',[cosign,'verify','--certificate-oidc-issuer',ISSUER,'--certificate-identity',IDENTITY,'--output','json',REF],180)
        claims=json.loads(raw)
        need(isinstance(claims,list) and len(claims)>0 and all(x.get('critical',{}).get('image',{}).get('docker-manifest-digest')==DIGEST for x in claims),'SIGNED_DIGEST_MISMATCH')
        save(OUT/'cosign-verified.json',raw)
        print('A4B_BASE_SIGNATURE=PASS',flush=True)
        d='/usr/bin/docker'
        p=subprocess.run([d,'image','inspect',REF],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        if p.returncode:
            need(shutil.disk_usage(P).free>=2*1024**3,'LOCAL_CAPACITY')
            run('PUBLIC_BASE_PULL',[d,'pull','--platform=linux/amd64',REF],600)
        imgs=json.loads(run('IMAGE_INSPECT',[d,'image','inspect',REF],20))
        need(len(imgs)==1 and REF in imgs[0].get('RepoDigests',[]) and imgs[0].get('Os')=='linux' and imgs[0].get('Architecture')=='amd64' and imgs[0].get('Config',{}).get('User')=='65532:65532','IMAGE_IDENTITY')
        save(OUT/'image-inspect.json',json.dumps(imgs,sort_keys=True).encode())
        print('A4B_BASE_IMAGE_IDENTITY=PASS',flush=True)
        cid=run('CREATE_UNSTARTED',[d,'create','--pull=never','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',REF],30).decode().strip()
        need(re.fullmatch('[a-f0-9]{64}',cid),'CONTAINER_ID')
        rows={}
        try:
            info=json.loads(run('CONTAINER_INSPECT',[d,'container','inspect',cid],20))
            need(len(info)==1 and info[0].get('Id')==cid and info[0].get('Image')==imgs[0]['Id'] and info[0].get('State',{}).get('Status')=='created','CONTAINER_IDENTITY')
            archive=run('DPKG_METADATA',[d,'cp',cid+':/var/lib/dpkg/status.d','-'],45)
            with tarfile.open(fileobj=io.BytesIO(archive),mode='r:*') as t:
                for item in t:
                    if not item.isfile(): continue
                    need(0<=item.size<=1024*1024,'PACKAGE_METADATA_CAP')
                    b=t.extractfile(item).read()
                    for para in b.decode('utf-8').split('\n\n'):
                        fields=dict(line.split(': ',1) for line in para.splitlines() if line.startswith(('Package: ','Version: ','Architecture: ')))
                        if 'Package' in fields and 'Version' in fields:
                            n=fields['Package']; val=fields['Version']
                            need(re.fullmatch('[a-z0-9+.-]+',n) and re.fullmatch('[A-Za-z0-9.+:~_-]+',val),'PACKAGE_FIELDS')
                            need(n not in rows or rows[n]==val,'PACKAGE_CONFLICT')
                            rows[n]=val
            need('libssl3t64' in rows and 'libc6' in rows,'PACKAGE_METADATA_MISSING')
            save(OUT/'package-versions.json',json.dumps(rows,sort_keys=True).encode())
        finally:
            need(run('REMOVE_UNSTARTED',[d,'rm',cid],30).decode().strip()==cid,'CONTAINER_CLEANUP')
        for n in ('libssl3t64','libc6','gcc-14-base','libgcc-s1','libstdc++6','libgomp1'):
            print('A4B_PACKAGE_'+n+'='+rows.get(n,'NOT_LISTED'),flush=True)
        rc=subprocess.run(['/usr/bin/dpkg','--compare-versions',rows['libssl3t64'],'ge','3.5.10-1~deb13u1'],env=env,timeout=10).returncode
        need(rc in (0,1),'VERSION_COMPARE')
        result={'digest':DIGEST,'signature':'PASS','packageMetadata':'PASS','opensslVersion':rows['libssl3t64'],'opensslTargetMet':rc==0,'fullSecurityAcceptance':False,'builds':0,'deployments':0}
        save(OUT/'summary.json',json.dumps(result,sort_keys=True).encode())
        print('A4B_OPENSSL_TARGET='+('MET' if rc==0 else 'NOT_MET'),flush=True)
        print('A4B_BASE_EVIDENCE=SAVED; FULL_SCAN_PENDING; CLOUD_BUILDS=0; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A4B_BASE_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,120}',s) else 'LOCAL_OR_REGISTRY_EVIDENCE_UNAVAILABLE')+'; NO_AUTO_RETRY',flush=True); sys.exit(1)
