#!/usr/bin/env python3
"""A3V remainder only: retained raw custody, packaged source, first scans."""
import os,sys,json,hashlib,pathlib,subprocess,tempfile,urllib.request,runpy,re
from datetime import datetime,timezone
P=pathlib.Path('/root/.local/state')
RAW=P/'oldx-a3v-raw-config-custody-20261205'
SIGNED=P/'oldx-a3v-recipe-continuation-20261205'
PRIOR=P/'oldx-a3v-post-build-verification-20261205'
OUT=P/'oldx-a3v-first-scan-20261205'
G='sha256:5f145c0589407ffc321ef2f39026d7dd4067d5b04bd140bbc36096c7950babe3'
B='sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'
BC='sha256:547351d91ab0a68f850b2ae32ca2ef0531d8a3a956ac0793d5cb2fbff4fde563'
REF='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-c2-gateway-h2ah@'+G
REV='b1168587a1e939f60b17de9ba5624e369b539676'
BASEURL='https://raw.githubusercontent.com/yasminparmar087-ops/oldx-website/c404b3eb96f0d9b2336687977768ad331c9e47d0/'
PINS={'scripts/step05-a3v-post-build.py':'0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8','scripts/step05-a3v-managed-frontend-recovery-provenance.py':'fa3d0d2ddcd6a4aecb97f1fe33778a6817c11c495273829169d89e64cdb0d05c','scripts/step05-a3v-post-build-report.py':'e20804fd1d5329fc18704a6796754a5bd404cdc3075c259b9569772ed29adf92','scripts/bajuto-task36-report.py':'c772d0131ee2a624289bdf0d5de7485071be9acd1d35a0b8c2e7828b83059a5b','deployment/four-role/a3v-managed-gateway-frontend-recovery.request.json':'d9236197ac3fd419c254e883e1a7d14f4812ebf8651d716cefca1264bfe55f61'}
def h(b): return hashlib.sha256(b).hexdigest()
def need(ok,label):
    if not ok: raise RuntimeError(label)
def read(p,limit=262144):
    need(not p.is_symlink() and p.is_file() and p.stat().st_uid==0 and not p.stat().st_mode&0o077,'PRIVATE_FILE_UNVERIFIED')
    with p.open('rb') as f: b=f.read(limit+1)
    need(0<len(b)<=limit,'EVIDENCE_SIZE'); return b
def verify_sbom(p,s,ref,config):
    obj=p['decode'](s); src=obj.get('source',{}).get('metadata',{})
    need(isinstance(obj.get('artifacts'),list) and len(obj['artifacts'])>0 and obj.get('descriptor',{}).get('version')=='1.57.1','SBOM_SCHEMA')
    need(src.get('userInput') in (ref,'docker:'+ref) or ref in (src.get('repoDigests') or []),'SBOM_REFERENCE')
    need(src.get('imageID') in (G,config) and (src.get('os'),src.get('architecture'))==('linux','amd64'),'SBOM_IDENTITY')
    if src.get('config') is not None: need(p['pinned_sbom_config'](src,config),'SBOM_CONFIG')
    return len(obj['artifacts'])
def main():
    need(os.geteuid()==0 and not sys.flags.optimize,'ROOT_REQUIRED'); os.umask(0o077); os.chdir('/')
    for d in (RAW,SIGNED,PRIOR):
        need(d.is_dir() and not d.is_symlink() and d.stat().st_uid==0 and not d.stat().st_mode&0o077,'PRIVATE_DIRECTORY')
    m=read(RAW/'gateway-manifest.json'); c=read(RAW/'gateway-config.json'); bm=read(RAW/'base-manifest.json'); bc=read(RAW/'base-config.json')
    receipt=read(SIGNED/'signed-provenance-verified.json'); sr=json.loads(receipt); rr=json.loads(read(RAW/'receipt.json'))
    need('sha256:'+h(m)==G and 'sha256:'+h(bm)==B and 'sha256:'+h(bc)==BC and m==read(PRIOR/'manifest.json'),'RAW_MANIFEST_PIN')
    need(sr['digest']==G and sr['job']=='9ef5610a-d0ee-4588-a778-fa0d1c7a3456' and sr['manifestSha256']==h(m) and sr['envelopeSha256']==h(read(PRIOR/'provenance.json',8*1024*1024)) and rr['digest']==G and rr['signedReceiptSha256']=='sha256:'+h(receipt),'SIGNED_RECEIPT_BINDING')
    cd='sha256:'+h(c)
    for manifest,config,dig in ((m,c,cd),(bm,bc,BC)):
        desc=json.loads(manifest)['config']; need(desc['digest']==dig and desc['size']==len(config),'CONFIG_DESCRIPTOR')
    need(not any((d/n).exists() for d in (RAW,SIGNED,PRIOR) for n in ('gateway.syft.json','gateway.grype.json','scan-summary.json')),'EARLIER_SCAN_EXISTS')
    with tempfile.TemporaryDirectory(prefix='a3v-scan-policy-',dir='/root') as tmp:
        root=pathlib.Path(tmp)
        for name,sha in PINS.items():
            b=urllib.request.urlopen(BASEURL+name,timeout=20).read(65537); need(len(b)<=65536 and h(b)==sha,'POLICY_PIN')
            path=root/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(b)
        p=runpy.run_path(str(root/'scripts/step05-a3v-post-build.py'))
        policy=p['load_policy'](); recipe=p['decode'](p['pinned'](p['RECIPE'],p['RECIPE_SHA']))
        need(recipe['source']['gitSource']['revision']==REV,'SOURCE_REVISION')
        for key,sha in (('SYFT','SYFT_SHA'),('GRYPE','GRYPE_SHA')):
            need(p['protected'](p[key]) and os.access(p[key],os.X_OK),'SCANNER_PATH'); p['pinned'](p[key],p[sha],128*1024*1024)
        env=p['environment'](p['CONFIG'])[1]; env['DOCKER_CONFIG']=str(root/'empty-docker'); (root/'empty-docker').mkdir()
        docker=p['DOCKER']; capture=p['capture']; save=p['save']
        def inspect():
            imgs=p['decode'](capture([docker,'image','inspect',REF],env,20))
            need(len(imgs)==1 and REF in imgs[0].get('RepoDigests',[]) and imgs[0].get('Id') in (G,cd) and (imgs[0].get('Os'),imgs[0].get('Architecture'))==('linux','amd64') and imgs[0].get('RootFS',{}).get('Layers')==json.loads(c)['rootfs']['diff_ids'],'LOCAL_IMAGE_BINDING')
            return imgs[0]['Id']
        imageid=inspect()
        db=p['decode'](capture([str(p['GRYPE']),'db','status','-o','json'],env,180)); need(db.get('valid') is True,'EXISTING_GRYPE_DB_INVALID'); db=p['db_metadata'](db,datetime.now(timezone.utc))
        def execute(work,phase):
            phase('IMAGE_CUSTODY')
            cid=capture([docker,'create','--pull=never','--network=none','--read-only',REF],env).strip().decode()
            need(re.fullmatch('[a-f0-9]{64}',cid),'CONTAINER_ID')
            try:
                info=p['decode'](capture([docker,'container','inspect',cid],env))
                need(len(info)==1 and info[0]['Id']==cid and info[0]['Image'] in (imageid,cd,G) and info[0]['Config']['Image']==REF and info[0]['State']['Status']=='created','CONTAINER_BINDING')
                files=[]
                for rel,name in [('functions/staging-marketplace/four-role/server.mjs','server.mjs'),('deployment/four-role/source-provenance.json','context.json')]:
                    target=work/name; capture([docker,'cp',cid+':/app/'+rel,str(target)],env); need(not target.is_symlink() and target.is_file(),'PACKAGED_FILE'); target.chmod(0o600); files.append(read(target))
            finally:
                need(capture([docker,'rm',cid],env).strip().decode()==cid,'CONTAINER_CLEANUP')
            policy['verify_image'](G[7:],m,c,bc,*files,REV)
            p['evidence'](work,'custody-verified',{'digest':G,'config':cd,'baseConfig':BC})
            print('A3V_PACKAGED_SOURCE_RUNTIME_CUSTODY=PASS',flush=True)
            need(inspect()==imageid,'IMAGE_CHANGED')
            phase('SYFT_SBOM')
            sbom_path=work/'gateway.syft.json'
            sbom=p['evidence_call']([str(p['SYFT']),'scan','docker:'+REF,'--scope','squashed','-o','syft-json'],env,sbom_path,600)
            verify_sbom(p,sbom,REF,cd); need(inspect()==imageid,'IMAGE_CHANGED_AFTER_SYFT')
            p['evidence'](work,'sbom-verified',{'digest':G,'sbomSha256':h(sbom)})
            print('A3V_SYFT_SBOM=PASS',flush=True)
            phase('GRYPE_SCAN')
            scan=p['evidence_call']([str(p['GRYPE']),'sbom:'+str(sbom_path),'-o','json'],env,work/'gateway.grype.json',600)
            need(sbom_path.read_bytes()==sbom,'SBOM_CHANGED')
            p['scan_summary'].__globals__['verify_sbom']=lambda s,r,i:verify_sbom(p,s,r,i)
            summary=p['scan_summary'](sbom,scan,REF,cd,db)
            p['evidence'](work,'scan-summary',{'digest':G,**summary})
            return summary
        return p['main'](state=OUT,verify=execute)
if __name__=='__main__':
    try: sys.exit(main())
    except (Exception,KeyboardInterrupt) as exc:
        reason=str(exc); print('A3V_FIRST_SCAN_STOP='+ (reason if re.fullmatch('[A-Z][A-Z0-9_]{2,79}',reason) else 'LOCAL_EVIDENCE_UNAVAILABLE')); sys.exit(1)
