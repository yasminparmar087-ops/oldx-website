"""Offline G2 evidence reconciliation. No SDK, subprocess, scanner or approval path."""
import base64
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile

AMENDMENT='a55d1a447d9e5dfa64dddec90b906a624c95ffc459f2c0253747c03e56bb0662'
DECISION='977cf68802b5a1afac744da2037be2cb89c0e08654c36bac8b45624eddceda12'
HOLD='98719164c380d84af6e85243f3a8fa1f5e9ba48ca0ee967661ae5034f35b47dd'
RECEIPT='fdd2227f950974b147ba0d1cbc7ea797db11ef5807d5b95ddc6661e14141ecca'
JOB='14877bee-e02c-471c-bc20-db78a48c7405'
BASE='c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
PINS={'priorBaseReport':'ce237ec08adb6bc6e6a365529de13e1c65948212c56cbfbd79fee306ffd33a57',
      'baseSBOM':'9e21aa7fcb13d3daa696a7f1490790962e0185857aef96377ba6841f23ec0fbd',
      'baseReport':'0ab235517166a2442fd1ab7d2f6a8d4320848a12e69753fe67a06d655c91f0b1',
      'baseDB':'934b2a8d3c38fa469767447e401aecb5860e99f94863c8513a009cea21f63bb1',
      'baseDelta':'c98bc286b93376b0c7890a7943a48c047cecb023a56de01374a85f367ca03811',
      'syft':'de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe',
      'grype':'322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b'}
M=1024**2


def need(ok):
    if not ok:
        raise ValueError('evidence')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bound(path,pin):
    need(path.resolve()==path and path.is_file())
    raw=path.read_bytes()
    need(sha(raw)==pin)
    return json.loads(raw)


def subjects(root,hold):
    job=root/'build-7674783913-7710136757'
    r=bound(root/('retrospective-'+JOB+'.json'),RECEIPT)
    need(hold['receipt']==RECEIPT and hold['job']==r['job']==JOB and
         hold['archive']==r['archive'] and hold['subjects']==r['subjects'] and
         hold['closure']==r['closure'] and len(r['subjects'])==4)
    closed=bound(job/'closed.json',r['closure'])
    bound(job/'billing/unlinked',closed['unlink'])
    base=bound(job/'base-manifest.json',BASE)
    images={'base':base}
    for tag,row in r['subjects'].items():
        name=tag.rsplit('/',1)[1].split(':')[0]
        path=job/name
        manifest=bound(path/'manifest.json',row['manifest'])
        if 'manifests' in manifest:
            linux,=[x for x in manifest['manifests'] if x['platform']['os']=='linux'
                    and x['platform']['architecture']=='amd64']
            manifest=bound(path/'platform.json',linux['digest'].removeprefix('sha256:'))
        prefix=lambda m:[(d['digest'],d['size']) for d in m['layers']]
        need(prefix(manifest)[:len(base['layers'])]==prefix(base))
        images[tag.rsplit(':',1)[0]+'@sha256:'+row['manifest']]=manifest
    need(len(images)==5)
    return images


def roots(home):
    owners=[home,Path('/home/bajuto-dev')]
    for parent in [Path('/var/tmp'),Path('/tmp'),*owners,
                   *(h/d for h in owners for d in ('.cache','.local/state','.local/share','Downloads'))]:
        if not parent.is_dir() or parent.resolve()!=parent:
            continue
        for path in parent.iterdir():
            if re.search('oldx|bajuto|step[-_]?05|grype|syft|anchore|g2[-_]|oci[-_]|sbom|provenance|single-owner',path.name,re.I):
                yield path
    for path in [Path('/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256'),
                 Path('/var/lib/docker/containerd/daemon/io.containerd.content.v1.content/blobs/sha256')]:
        if path.is_dir():
            yield path


def files(paths,errors):
    seen=set()
    for root in paths:
        if root.resolve()!=root:
            continue
        for parent,dirs,names in os.walk(root,onerror=lambda e:errors.append(e.filename)):
            dirs[:]=[d for d in dirs if d not in {'.git','node_modules','.ssh','.gnupg','.aws','gcloud','credentials'}]
            for name in names:
                item=Path(parent)/name
                if item not in seen:
                    seen.add(item)
                    yield item
        if root.is_file():
            yield root


def database(db,now):
    built=datetime.fromisoformat(db['built'].replace('Z','+00:00'))
    until=built+timedelta(hours=48)
    # Grype's third component is a compatible addition. Keep model 6, revision 1 and floor 10.
    ok=db.get('valid') is True and re.fullmatch(r'v?6\.1\.[1-9][0-9]+',str(db.get('schemaVersion')))
    return dict(built=db['built'],exclusiveEnd=until.isoformat(),
                status='current' if ok and built<=now<until else
                'expired' if ok and now>=until else 'review')


def inspect_archive(path,configs,blobs):
    # Inspect retained Docker saves or OCI tars in place. Never extract or run layers.
    with tarfile.open(path,'r:') as tar:
        entries={}
        for entry in tar:
            need(len(entries)<4096 and entry.name not in entries)
            entries[entry.name]=entry
        def stream(name):
            row=entries[name]
            need(row.isfile() and 0<row.size<=2048*M)
            return tar.extractfile(row)
        for name in entries:
            if name.startswith('blobs/sha256/') and 'sha256:'+name.split('/')[-1] in blobs:
                with stream(name) as f:
                    digest='sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
                if digest in blobs:
                    blobs[digest].append(str(path)+'#'+name)
        if 'manifest.json' not in entries:
            return {}
        need(entries['manifest.json'].size<M)
        result={}
        for item in json.load(stream('manifest.json')):
            need(entries[item['Config']].size<M)
            raw=stream(item['Config']).read()
            key='sha256:'+sha(raw)
            if key not in configs:
                continue
            ids=json.loads(raw)['rootfs']['diff_ids']
            need(len(ids)==len(item['Layers'])==configs[key])
            total=0
            for name,diff in zip(item['Layers'],ids):
                h=hashlib.sha256()
                with stream(name) as f:
                    compressed=f.read(2)==b'\x1f\x8b'
                    f.seek(0)
                    data=gzip.GzipFile(fileobj=f) if compressed else f
                    while chunk:=data.read(M):
                        total+=len(chunk)
                        need(total<=2048*M)
                        h.update(chunk)
                need('sha256:'+h.hexdigest()==diff)
            result[key]=str(path)
        return result


def discover(paths,images,now):
    errors=[]
    findings=defaultdict(set)
    blobs={d['digest']:[] for m in images.values() for d in [m['config'],*m['layers']]}
    sizes={d['size'] for m in images.values() for d in [m['config'],*m['layers']]}
    configs={m['config']['digest']:len(m['layers']) for m in images.values()}
    found,archives,dbs,syft,grype,inventory,links={},{},{},{},{},{},{}
    for path in files(paths,errors):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size=path.stat().st_size
            name=path.name.lower()
            evidence=re.search('sbom|syft|grype|inventory|scan|risk|report|vuln|cve|delta|db[-_.]|status|decision|owner|accept|custody|single|hosted',name)
            if re.search('credential|token|password|private.key|secret.value',name):
                continue
            if not size or size>2048*M:
                continue
            if size in sizes or name in ('syft','grype','vulnerability.db'):
                with path.open('rb') as f:
                    digest=hashlib.file_digest(f,'sha256').hexdigest()
                if 'sha256:'+digest in blobs:
                    blobs['sha256:'+digest].append(str(path))
                    continue
                if digest in PINS.values():
                    found[digest]=str(path)
            if name.endswith('.tar') and 'source' not in name and 'db' not in name:
                for key,value in inspect_archive(path,configs,blobs).items():
                    with path.open('rb') as f:
                        archives[key]=dict(path=value,sha256=hashlib.file_digest(f,'sha256').hexdigest())
                continue
            if size<65536 and path.parent.name.startswith('step05-review-') and sha(path.read_bytes())==DECISION:
                found[DECISION]=str(path)
                continue
            if not (evidence or name.endswith('.json') and (size<65536 or size>M)) or size>128*M:
                continue
            raw=path.read_bytes()
            digest=sha(raw)
            if digest in PINS.values() or digest==DECISION:
                found[digest]=str(path)
            if not raw.lstrip().startswith(b'{'):
                continue
            obj=json.loads(raw)
            desc=obj.get('descriptor',{})
            if 'built' in obj and 'schemaVersion' in obj:
                dbs[digest]=database(obj,now)
            if 'nativeOrWasm' in obj and 'archiveSha256' in obj:
                inventory[obj['archiveSha256']]=dict(path=str(path),sha256=digest,native=len(obj['nativeOrWasm']))
            if 'configSha256' in obj and 'archiveSha256' in obj and 'sbomSha256' in obj:
                links.setdefault('sha256:'+obj['configSha256'],set()).add((obj['archiveSha256'],obj['sbomSha256']))
            if 'grypeSha256' in obj and 'sbomSha256' in obj:
                links[obj['grypeSha256']]=obj.get('grypeInputSbomSha256',obj['sbomSha256'])
            if desc.get('name')=='syft' and desc.get('version')=='1.57.1' and obj.get('artifacts'):
                meta=obj['source']['metadata']
                key=meta['imageID']
                if key in configs and (meta['os'],meta['architecture'])==('linux','amd64'):
                    if 'config' in meta and meta['config'] is not None:
                        need('sha256:'+sha(base64.b64decode(meta['config'],validate=True))==key)
                    syft[digest]=(key,obj['source']['type'],meta,str(path))
            if desc.get('name')=='grype' and desc.get('version')=='0.122.1':
                target=obj['source']['target']
                if not isinstance(target,dict) or target.get('imageID') not in configs:
                    continue
                db=database(desc['db']['status'],now)
                cfg=desc['configuration']
                ignore=cfg['ignore']
                filtered=bool(obj.get('ignoredMatches') or any(cfg[k] for k in
                    ('only-fixed','only-notfixed','ignore-wontfix','vex-documents','vex-add')) or
                    ignore!=[] and sha((json.dumps(ignore,sort_keys=True)+'\n').encode())!=
                    '77b617909990589e01e465644fcf3a682e0ea89eaac0f3e69408a9a4808f79ac')
                counts=Counter(x['vulnerability']['severity'] for x in obj['matches'])
                for match in obj['matches']:
                    vuln=match['vulnerability']
                    pkg=match.get('artifact',{})
                    identity=[vuln.get('id'),vuln.get('namespace'),vuln.get('severity'),
                              pkg.get('name'),pkg.get('version'),pkg.get('type'),vuln.get('fix')]
                    findings[json.dumps(identity,sort_keys=True)].add(digest)
                grype[digest]=(obj['source'],dict(path=str(path),db=db,filtered=filtered,counts=counts))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,tarfile.TarError,EOFError,RecursionError):
            errors.append(str(path))
    groups={}
    for image,m in images.items():
        key=m['config']['digest']
        group=groups.setdefault(key,dict(images=[],sboms={},reports={},missing=[],review=[]))
        group['images'].append(image)
        if len(group['images'])>1:
            continue
        if key in archives:
            group['archive']=archives[key]
            inv=inventory.get(archives[key]['sha256'])
            if inv:
                group['inventory']=inv
        if 'inventory' not in group:
            group['missing'].append('native/file inventory binding')
        for digest,(config,kind,meta,path) in syft.items():
            if config!=key:
                continue
            group['sboms'][digest]=path
            for report,(source,info) in grype.items():
                if source==dict(type=kind,target=meta):
                    group['reports'][report]=dict(info)
        for archive,sbom in links.get(key,()):
            if sbom in group['sboms'] and archive in inventory and 'inventory' not in group:
                group['retainedInventoryCandidate']=inventory[archive]
        for report,info in group['reports'].items():
            info['inputBound']=links.get(report) in group['sboms']
            if report==PINS['baseReport'] and PINS['baseSBOM'] in group['sboms'] and image=='base':
                info['inputBound']=True
        if not group['sboms']:
            group['missing'].append('Syft identity')
        if not any(x['inputBound'] and not x['filtered'] and x['db']['status']=='current'
                   for x in group['reports'].values()):
            group['missing'].append('current unfiltered Grype + exact SBOM input binding')
        group['review'].append('verify custody, supplement coverage, native reachability and residuals')
    needed={}
    for image,m in images.items():
        key=m['config']['digest']
        if key in archives:
            continue
        for d in [m['config'],*m['layers']]:
            if not blobs[d['digest']]:
                needed.setdefault(d['digest'],dict(size=d['size'],images=[]))['images'].append(image)
    reviews=[dict(finding=json.loads(identity),reports=sorted(reports))
             for identity,reports in sorted(findings.items())]
    return dict(groups=groups,findings=reviews,cache={k:v for k,v in blobs.items() if v},uncached=needed,
                pinned={k:found.get(v) for k,v in PINS.items()},decision=found.get(DECISION),
                dbStatus=dbs,unclassified=errors)


def main(home):
    need(sha(Path(__file__).with_name('STEP05_SINGLE_OWNER_AMENDMENT.md').read_bytes())==AMENDMENT)
    path,=[p for p in home.glob('step05-review-*/hosted-HOLD-*.json')
           if not p.is_symlink() and sha(p.read_bytes())==HOLD]
    hold=bound(path,HOLD)
    images=subjects(path.parent,hold)
    now=datetime.now(timezone.utc)
    paths=list(roots(home))
    report=discover(paths,images,now)
    if not report['decision']:
        sys.exit('HOLD retained decision hash not located. Preserve the existing decision.')
    report.update(amendment=AMENDMENT,decisionHash=DECISION,hold=HOLD,receipt=RECEIPT,
                  source=hold['archive'],job=JOB,utc=now.isoformat(),roots=list(map(str,paths)),
                  executionAllowed=False,runtimeAccepted=False,script=sha(Path(__file__).read_bytes()))
    raw=json.dumps(report,sort_keys=True,separators=(',',':')).encode()
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix='g2-review-',suffix='.json',delete=False) as f:
        f.write(raw)
    print('G2 HOLD',Path(f.name).name,sha(raw),'owner decision and amendment matched')
    print('Pinned local evidence:',[k for k,v in report['pinned'].items() if v])
    print('Grouped historical/current findings for review',len(report['findings']))
    print('Local DB records',dict(Counter(d['status'] for d in report['dbStatus'].values())))
    print('Cache gaps only, not download requests')
    print('Unique cached blobs',len(report['cache']),'uncached',len(report['uncached']),
          'upper bytes',sum(d['size'] for d in report['uncached'].values()),'unclassified',len(report['unclassified']))
    for key,g in report['groups'].items():
        print(key[:19],[i.split('@')[0].split('/')[-1] for i in g['images']],'archive',bool(g.get('archive')),
              'inventory candidate',bool(g.get('retainedInventoryCandidate')),
              'SBOMs',len(g['sboms']),'reports',[(x['db']['status'],x['db']['exclusiveEnd'],dict(x['counts'])) for x in g['reports'].values()],
              'gaps',g['missing'])


if __name__=='__main__':
    os.umask(0o077)
    try:
        main(Path.home())
    except Exception as exc:
        import traceback
        sys.exit('HOLD '+type(exc).__name__+' '+str([(x.name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]))
