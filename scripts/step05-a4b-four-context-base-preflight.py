#!/usr/bin/env python3
"""A4B preflight: independently freeze four exact Git-source contexts; no build."""
import hashlib,json,os,pathlib,re,shutil,subprocess,sys,tarfile,tempfile
P=pathlib.Path('/root/.local/state')
OUT=P/'oldx-a4b-context-preflight-20261205'
SRC='f696ca0ed451da2b2341fa91f4052d03e95167ae'
REPO='https://github.com/yasminparmar087-ops/oldx-website.git'
G='sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'
REF='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah@'+G
APPROVAL='--owner-approved-a4b-four-image-preflight'
JS=r"""
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const hash=b=>createHash('sha256').update(b).digest('hex');
const source='f696ca0ed451da2b2341fa91f4052d03e95167ae';
const pins=[
 ['scripts/step05-four-role-packaging.mjs','21ff3728506cd5181fd83d248605a7131b68050724786aa82696c4bb8435001d'],
 ['scripts/step05-four-role-source-audit.mjs','2916b2fa6c2272370be9a513fa3286dd6cc8548f66da52108599187a684aeb0f'],
 ['functions/staging-marketplace/four-role/server.mjs','7db09aa62047abde517bac858a6d072ef70195948848d82e4d24d7fbc74b131d']];
assert.equal(process.getuid(),65532);
assert.equal(process.versions.node.split('.')[0],'24');
assert(Number(process.versions.node.split('.')[1])>=12);
for(const [p,h] of pins) assert.equal(hash(await readFile('/src/'+p)),h);
const {prepareCandidateContext}=await import('/src/scripts/step05-four-role-packaging.mjs');
const rows=[];
for(const role of ['mediator','backend','reader','gateway']){
 const target='/tmp/'+role;
 const result=await prepareCandidateContext({root:'/src',role,target,sourceRevision:source});
 const bytes=await readFile(target+'/deployment/four-role/source-provenance.json');
 const p=JSON.parse(bytes);
 assert.equal(result.provenanceSha256,hash(bytes));
 assert.equal(p.sourceRevision,source);assert.equal(p.role,role);
 assert.equal(p.files['functions/staging-marketplace/four-role/server.mjs'],pins[2][1]);
 const paths=Object.keys(p.inputs).sort();
 const inv=paths.map(k=>p.inputs[k]+'  '+k+'\n').join('');
 const df=await readFile(target+'/deployment/four-role/Dockerfile.'+role,'utf8');
 const runs=df.split(/\r?\n/).filter(x=>x.startsWith('RUN '));
 const installs={mediator:'RUN npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund',backend:'RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund'};
 const guard='RUN --network=none ["/nodejs/bin/node", "scripts/step05-four-role-image-import-check.mjs", "'+role+'"]';
 assert.deepEqual(runs,['reader','gateway'].includes(role)?[guard]:[installs[role],guard]);
 const lock=JSON.parse(await readFile(target+'/deployment/four-role/'+role+'/package-lock.json','utf8'));
 const entries=Object.entries(lock.packages).filter(([k])=>k);
 assert.equal(entries.length,{mediator:170,backend:181,reader:0,gateway:0}[role]);
 const ws=entries.filter(([k])=>k.endsWith('/websocket-driver'));
 const ex=entries.filter(([k])=>k.endsWith('/websocket-extensions'));
 const pkg=JSON.parse(await readFile(target+'/deployment/four-role/'+role+'/package.json','utf8'));
 const affected=['mediator','backend'].includes(role);
 assert.equal(ws.length,affected?1:0);
 assert.equal(ex.length,affected?1:0);
 if(affected){
   assert.equal(pkg.overrides['websocket-driver'],'0.8.3');
   assert.equal(ws[0][1].version,'0.8.3');
   assert.equal(ws[0][1].integrity,'sha512-p8+UX0d2H+gKfbaHOhr201sNQ/+vmkCULSGqRJp5pOxzOG8KKGnbuzqDuhoPqnKNC/vgM1c0COdMKSTjasDNpA==');
   assert.equal(ex[0][1].version,'0.3.0');
   assert.equal(ex[0][1].integrity,'sha512-BPYQfFy0QTIibncavBZWTnHn1SpJzq1f+2u6qPN6SnoaTwKNV5U/PKhgddcmGdPZuPnXXw41AYi0u8BqOkbEbA==');
 }
 const base='FROM --platform=linux/amd64 gcr.io/distroless/nodejs24-debian13:nonroot@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec';
 assert.equal(df.split(/\r?\n/).filter(x=>x.startsWith('FROM ')&&x.includes('gcr.io/distroless/')).join('\n'),base);
 for(const [k,v] of entries){const u=new URL(v.resolved);assert.equal(u.origin,'https://registry.npmjs.org');assert(!u.username&&!u.password);assert(/^sha512-[A-Za-z0-9+/]+=*$/.test(v.integrity));}
 rows.push({role,sourceRevision:source,provenanceSha256:hash(bytes),inventorySha256:hash(inv),inputCount:paths.length,lockedPackageEntries:entries.length});
}
console.log(JSON.stringify({sourceRevision:source,node:process.versions.node,rows}));
"""
def need(ok,label):
    if not ok: raise ValueError(label)
def main():
    need(os.geteuid()==0 and not sys.flags.optimize and sys.argv[1:]==[APPROVAL],'ROOT_APPROVAL')
    os.umask(0o077); os.chdir('/')
    need(not os.path.lexists(OUT),'PREFLIGHT_ALREADY_SAVED')
    need(shutil.disk_usage(P).free>=1024**3,'LOCAL_CAPACITY')
    env={'PATH':'/usr/bin:/bin','HOME':'/root','LC_ALL':'C','DOCKER_HOST':'unix:///var/run/docker.sock'}
    d=json.loads(subprocess.check_output(['/usr/bin/docker','image','inspect',REF],env=env,timeout=20))
    need(len(d)==1 and REF in d[0].get('RepoDigests',[]) and d[0].get('Os')=='linux' and d[0].get('Architecture')=='amd64' and d[0].get('Config',{}).get('User')=='65532:65532','EXISTING_GATEWAY_RUNNER_UNAVAILABLE')
    print('A4B_EXISTING_NODE_RUNNER=AVAILABLE_NO_PULL',flush=True)
    # Public tag metadata only. A changed digest is not proof of patched packages or signature.
    base={'status':'REGISTRY_METADATA_UNAVAILABLE','pinnedChild':'sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'}
    try:
        r=subprocess.run(['/usr/bin/docker','buildx','imagetools','inspect','--raw','gcr.io/distroless/nodejs24-debian13:nonroot'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
        if r.returncode==0 and 0<len(r.stdout)<=1048576:
            idx=json.loads(r.stdout)
            matches=[m for m in idx.get('manifests',[]) if m.get('platform',{}).get('os')=='linux' and m.get('platform',{}).get('architecture')=='amd64']
            if len(matches)==1 and re.fullmatch('sha256:[a-f0-9]{64}',matches[0].get('digest','')):
                child=matches[0]['digest']; base['observedChild']=child
                base['status']='SAME_PINNED_CHILD' if child==base['pinnedChild'] else 'NEW_CHILD_UNVERIFIED'
        else:
            base['exit']=r.returncode
    except (OSError,ValueError,subprocess.TimeoutExpired):
        pass
    print('A4B_PUBLIC_BASE_METADATA='+json.dumps(base,sort_keys=True),flush=True)
    # Freeze currently reviewed source regardless of tag probe; no build authorization implied.

    with tempfile.TemporaryDirectory(prefix='a4b-source-',dir=P) as work:
        w=pathlib.Path(work); git=w/'git'; src=w/'source'; home=w/'home'; home.mkdir(); src.mkdir(mode=0o755); src.chmod(0o755)
        ge={'PATH':'/usr/bin:/bin','HOME':str(home),'LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_NO_REPLACE_OBJECTS':'1'}
        def run(args,**kwargs): return subprocess.run(['/usr/bin/git',*args],env=ge,stdin=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=180,check=True,**kwargs)
        run(['init','--bare',str(git)],stdout=subprocess.DEVNULL)
        run(['--git-dir='+str(git),'-c','protocol.file.allow=never','fetch','--no-tags','--depth=1',REPO,SRC],stdout=subprocess.DEVNULL)
        need(run(['--git-dir='+str(git),'rev-parse','FETCH_HEAD'],stdout=subprocess.PIPE).stdout.decode().strip()==SRC,'SOURCE_COMMIT')
        archive=w/'source.tar'
        with archive.open('xb') as f: run(['--git-dir='+str(git),'archive','--format=tar',SRC],stdout=f)
        need(archive.stat().st_size<=256*1024*1024,'SOURCE_ARCHIVE_CAP')
        with tarfile.open(archive,'r:') as t:
            need(all(m.isfile() or m.isdir() for m in t.getmembers()),'SOURCE_SPECIAL_ENTRY')
            t.extractall(src,filter='data')
        # Container sees only this immutable source snapshot, no host credentials.
        for root,dirs,files in os.walk(src):
            pathlib.Path(root).chmod(0o755)
            for name in files: (pathlib.Path(root)/name).chmod(0o444)
        print('A4B_SOURCE_COMMIT=VERIFIED',flush=True)
        cmd=['/usr/bin/docker','run','--rm','--pull=never','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=128','--memory=768m','--cpus=1','--user=65532:65532','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777','--mount','type=bind,src='+str(src)+',dst=/src,readonly','--entrypoint','/nodejs/bin/node',REF,'--experimental-vm-modules','--input-type=module','-e',JS]
        r=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=240)
        if r.returncode!=0:
            print('A4B_NODE_EXIT='+str(r.returncode),flush=True)
            print('A4B_NODE_ERROR='+r.stderr.decode('utf-8','replace')[-1600:],flush=True)
            raise ValueError('CONTEXT_PREFLIGHT_FAILED')
        result=json.loads(r.stdout)
        need(result.get('sourceRevision')==SRC and [x['role'] for x in result['rows']]==['mediator','backend','reader','gateway'],'CONTEXT_SCOPE')
        for x in result['rows']:
            need(x['sourceRevision']==SRC and all(re.fullmatch('[a-f0-9]{64}',x[k]) for k in ('provenanceSha256','inventorySha256')) and type(x['inputCount']) is int and 0<x['inputCount']<=300,'CONTEXT_RECEIPT')
        result['baseProbe']=base
        OUT.mkdir(mode=0o700)
        with (OUT/'context-pins.json').open('x') as f:
            json.dump(result,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
        for x in result['rows']: print('A4B_CONTEXT='+json.dumps(x,sort_keys=True),flush=True)
        print('A4B_CONTEXT_PREFLIGHT=PASS; BASE_SELECTION_PENDING; CLOUD_BUILDS=0; PRODUCT=OFF; PRODUCTION=OFF',flush=True)
if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e); print('A4B_PREFLIGHT_STOP='+(s if re.fullmatch('[A-Z][A-Z0-9_]{2,100}',s) else 'LOCAL_SOURCE_OR_RUNNER_UNAVAILABLE'),flush=True); sys.exit(1)
