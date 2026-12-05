#!/usr/bin/env python3
"""A4B: verify observed public Distroless child, inspect packages without executing it."""
import hashlib,io,json,os,pathlib,re,shutil,subprocess,sys,tarfile,tempfile
P=pathlib.Path('/root/.local/state')
PRIOR=P/'oldx-a4b-new-base-verification-20261205'
OUT=P/'oldx-a4b-new-base-identity-continuation-20261205'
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
    need(os.geteuid()==0 and sys.argv[1:]==['--a4b-base-identity-continuation-only'],'SCOPE')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'EVIDENCE_EXISTS_NO_REPLAY')
    need(CONTEXT.is_file() and not CONTEXT.is_symlink() and CONTEXT.stat().st_size<=65536,'CONTEXT_RECEIPT')
    c=json.loads(CONTEXT.read_bytes())
    need(c.get('sourceRevision')==SOURCE and [r.get('role') for r in c['rows']]==['mediator','backend','reader','gateway'] and c.get('baseProbe')=={'status':'NEW_CHILD_UNVERIFIED','observedChild':DIGEST,'pinnedChild':OLD},'CONTEXT_BINDING')
    f=PRIOR/'cosign-verified.json'
    import stat
    fd=os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=8*1024*1024,'PRIVATE_SIGNATURE_RECEIPT')
        raw=stream.read(8*1024*1024+1)
    need(hashlib.sha256(raw).hexdigest()=='7e5febc5f317f8f253d6c868b62ad9ed97e8866e2ed9177097a87f1a80f3b6f9','RETAINED_SIGNATURE_HASH')
    claims=json.loads(raw)
    need(isinstance(claims,list) and claims and all(x.get('critical',{}).get('image',{}).get('docker-manifest-digest')==DIGEST for x in claims),'SIGNED_DIGEST_MISMATCH')
    print('A4B_RETAINED_SIGNATURE=PASS_NO_REPLAY',flush=True)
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
        d='/usr/bin/docker'
        imgs=json.loads(run('IMAGE_INSPECT',[d,'image','inspect',REF],20))
        need(len(imgs)==1 and REF in imgs[0].get('RepoDigests',[]) and imgs[0].get('Os')=='linux' and imgs[0].get('Architecture')=='amd64' and imgs[0].get('Config',{}).get('User')=='65532','LOCAL_IDENTITY_DRIFT')
        ctr=shutil.which('ctr',path=env['PATH'])
        need(ctr is not None,'CTR_UNAVAILABLE')
        cmd=None
        for sock in ('/var/run/docker/containerd/containerd.sock','/run/containerd/containerd.sock'):
            if not pathlib.Path(sock).exists(): continue
            a=[ctr,'--address',sock,'--namespace','moby','content','get']
            z=subprocess.run(a+[DIGEST],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            if z.returncode==0 and 0<len(z.stdout)<=262144 and 'sha256:'+hashlib.sha256(z.stdout).hexdigest()==DIGEST:
                cmd=a; manifest=z.stdout; break
        need(cmd is not None,'EXACT_LOCAL_MANIFEST_UNAVAILABLE')
        m=json.loads(manifest); cfg=m['config']; cd=cfg['digest']
        need(m.get('schemaVersion')==2 and 'manifests' not in m and re.fullmatch('sha256:[a-f0-9]{64}',cd) and type(cfg['size']) is int and 0<cfg['size']<=262144,'MANIFEST_CONFIG_DESCRIPTOR')
        rawcfg=run('RAW_CONFIG',cmd+[cd],20,262144)
        need(len(rawcfg)==cfg['size'] and 'sha256:'+hashlib.sha256(rawcfg).hexdigest()==cd,'RAW_CONFIG_DIGEST')
        x=json.loads(rawcfg)
        need(x.get('os')=='linux' and x.get('architecture')=='amd64' and x.get('config',{}).get('User')=='65532' and imgs[0].get('Id') in (DIGEST,cd) and imgs[0].get('RootFS',{}).get('Layers')==x.get('rootfs',{}).get('diff_ids'),'RAW_CONFIG_IDENTITY')
        save(OUT/'manifest.json',manifest); save(OUT/'config.json',rawcfg)
        save(OUT/'image-inspect.json',json.dumps(imgs,sort_keys=True).encode())
        print('A4B_RAW_MANIFEST_CONFIG=PASS',flush=True)
        cid=run('CREATE_UNSTARTED',[d,'create','--pull=never','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',REF],30).decode().strip()
        need(re.fullmatch('[a-f0-9]{64}',cid),'CONTAINER_ID')
        rows={}
        try:
            info=json.loads(run('CONTAINER_INSPECT',[d,'container','inspect',cid],20))
            need(len(info)==1 and info[0].get('Id')==cid and info[0].get('Image')==imgs[0]['Id'] and info[0].get('State',{}).get('Status')=='created','CONTAINER_IDENTITY')
            def file_bytes(path):
                data=run('COPY_METADATA',[d,'cp',cid+':'+path,'-'],30,262144)
                with tarfile.open(fileobj=io.BytesIO(data),mode='r:*') as t:
                    files=[v for v in t if v.isfile()]
                    need(len(files)==1 and files[0].size<=65536,'ACCOUNT_METADATA_SHAPE')
                    return t.extractfile(files[0]).read()
            passwd=file_bytes('/etc/passwd')
            accounts=[line.split(':') for line in passwd.decode('utf-8').splitlines()]
            users=[v for v in accounts if len(v)==7 and v[2]=='65532']
            need(len(users)==1 and users[0][3]=='65532','NONROOT_PRIMARY_GID')
            group=file_bytes('/etc/group')
            groups=[line.split(':') for line in group.decode('utf-8').splitlines()]
            need(len([v for v in groups if len(v)==4 and v[2]=='65532'])==1,'NONROOT_GROUP_METADATA')
            save(OUT/'nonroot-identity.json',json.dumps({'configuredUser':'65532','uid':65532,'primaryGid':65532,'rawConfigDigest':cd,'signatureReceiptSha256':'7e5febc5f317f8f253d6c868b62ad9ed97e8866e2ed9177097a87f1a80f3b6f9'},sort_keys=True).encode())
            print('A4B_NONROOT_UID_GID=PASS_65532_65532',flush=True)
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
