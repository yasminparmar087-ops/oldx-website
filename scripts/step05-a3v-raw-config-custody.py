import hashlib,json,os,pathlib,resource,shutil,subprocess,tarfile,tempfile
P=pathlib.Path('/root/.local/state'); old=P/'oldx-a3v-recipe-continuation-20261205'; prior=P/'oldx-a3v-post-build-verification-20261205'; dest=P/'oldx-a3v-raw-config-custody-20261205'
H=lambda b:'sha256:'+hashlib.sha256(b).hexdigest()
G='sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'; B='sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'; BC='sha256:547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563'
assert os.geteuid()==0 and not dest.exists() and not dest.is_symlink(),'OWNER_OR_NEW_RECEIPT_REQUIRED'
os.umask(0o077)
m=(prior/'manifest.json').read_bytes(); receipt=json.loads((old/'signed-provenance-verified.json').read_bytes()); assert H(m)==G and receipt['digest']==G and receipt['manifestSha256']==G[7:],'RETAINED_RECEIPT_MISMATCH'
gc=json.loads(m)['config']['digest']
env={'PATH':'/usr/bin:/bin','HOME':'/root','LC_ALL':'C','DOCKER_HOST':'unix:///var/run/docker.sock'}
items=[('gateway','asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah@'+G,G,gc),('base','gcr.io/distroless/nodejs24-debian13@'+B,B,BC)]
ctr=shutil.which('ctr',path=env['PATH']); sockets=['/var/run/docker/containerd/containerd.sock','/run/containerd/containerd.sock']; records=[]
def verify(man,cfg,md,cd):
    desc=json.loads(man)['config']; data=json.loads(cfg); assert H(man)==md and H(cfg)==cd and desc['digest']==cd and desc['size']==len(cfg) and (data['os'],data['architecture'])==('linux','amd64'),'RAW_CONFIG_MISMATCH'
def blob(archive,d):
    members=[x for x in archive.getmembers() if x.name in ('blobs/sha256/'+d[7:],d[7:]+'.json')]; assert len(members)==1 and members[0].isfile() and 0<members[0].size<=262144,'ARCHIVE_BLOB_UNAVAILABLE'; return archive.extractfile(members[0]).read()
def cap(): resource.setrlimit(resource.RLIMIT_FSIZE,(768*1024*1024,768*1024*1024))
for label,ref,md,cd in items:
    image=json.loads(subprocess.check_output(['/usr/bin/docker','image','inspect',ref],env=env,timeout=20)); assert len(image)==1 and ref in image[0]['RepoDigests'] and image[0]['Id'] in (md,cd) and (image[0]['Os'],image[0]['Architecture'])==('linux','amd64'),'LOCAL_REFERENCE_MISMATCH'
    pair=None
    if ctr:
        for sock in sockets:
            if not pathlib.Path(sock).exists(): continue
            try:
                vals=[subprocess.check_output([ctr,'--address',sock,'--namespace','moby','content','get',d],env=env,stderr=subprocess.DEVNULL,timeout=10) for d in (md,cd)]; verify(*vals,md,cd); pair=vals; break
            except (subprocess.SubprocessError,ValueError,KeyError,AssertionError,OSError): pass
    method='CONTAINERD_CONTENT'
    if pair is None:
        method='DOCKER_SAVE'; print(label.upper()+'_ARCHIVE_FALLBACK',flush=True)
        with tempfile.TemporaryFile(dir=P) as f:
            subprocess.run(['/usr/bin/docker','image','save',ref],env=env,stdout=f,stderr=subprocess.DEVNULL,timeout=300,check=True,preexec_fn=cap); f.seek(0)
            with tarfile.open(fileobj=f,mode='r:') as a: pair=[blob(a,d) for d in (md,cd)]
    verify(*pair,md,cd); records.append((label,md,cd,method,*pair)); print(label.upper()+'_RAW_MANIFEST_CONFIG=PASS '+method,flush=True)
dest.mkdir(mode=0o700)
for label,md,cd,method,man,cfg in records:
    for suffix,data in [('manifest.json',man),('config.json',cfg)]:
        with (dest/(label+'-'+suffix)).open('xb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
with (dest/'receipt.json').open('x') as f: json.dump({'digest':G,'signedReceiptSha256':H((old/'signed-provenance-verified.json').read_bytes()),'images':[{'role':a,'manifest':b,'config':c,'method':d} for a,b,c,d,_,_ in records]},f); f.flush(); os.fsync(f.fileno())
print('A3V_RAW_CONFIG_CUSTODY=PASS; SCANS_PENDING; PRODUCT=OFF; PRODUCTION=OFF')
