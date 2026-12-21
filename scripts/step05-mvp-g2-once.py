"""One owner-gated, G2 batch with bounded billing recovery. No registry discovery or runtime authority."""
import hashlib, io, json, os, pwd, re, shutil, signal, subprocess, sys, tarfile, tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit
import gzip

HERE=Path(__file__).resolve().parent
REPORT='8702a3dbfcfc1085941fc510688c09e821518b8036189bedf001be6188423daf'
END=datetime.fromisoformat('2026-12-18T13:13:02+00:00')
HOST='asia-south1-docker.pkg.dev'
PREFIX=HOST+'/bajuto-step05-synth/bajuto-step05-synth-images/'
M=1024**2
utc=lambda:datetime.now(timezone.utc)
sha=lambda data:hashlib.sha256(data).hexdigest()
encode=lambda x:json.dumps(x,sort_keys=True,separators=(',',':')).encode()


def check(ok,label):
    if not ok:
        raise ValueError(label)


def load(name,pin):
    path=HERE/('step05-'+name+'.py')
    raw=path.read_bytes()
    check(sha(raw)==pin,'HELPER_PIN')
    scope=dict(__name__='offline',__file__=str(path))
    exec(compile(raw,str(path),'exec'),scope)
    return scope


command=load('mvp-g2-command','3a4c1a40fd10c8b1b155cde7311a8994688488edcb3fa4f44ec43a86c415cffa')
recovery=load('mvp-g2-recovery','ceac6de5607b9d9234b2baaed2155b0193aba6730e01794e71590a241a81c789')
g=load('mvp-g2','e526ac1fe255d4a3e90521b5f315ad10c313c759f65c6e47ddb38708979600cc')
v=load('v2-verify-four-role-build','b6261a7924b49d1c5368ac95fbe66cbb043a11d0e25c2cfa68e8a316504773d3')
c=load('v2-collect-final-base',v['PINS']['step05-v2-collect-final-base.py'])
overlay=load('v2-reconcile-final-base',v['PINS']['step05-v2-reconcile-final-base.py'])
scanner=load('a3v-post-build','0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8')
decode=scanner['decode']


def save(path,data):
    raw=data if isinstance(data,bytes) else encode(data)
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return sha(raw)


def digest(path):
    check(path.resolve()==path and path.is_file(),'FILE_SCOPE')
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def layer(raw):
    if raw[:2]==b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
            raw=f.read(512*M+1)
    check(0<len(raw)<=512*M,'LAYER_SIZE')
    return raw


def member(tar,name,limit=512*M):
    item=tar.getmember(name)
    check(item.isfile() and 0<item.size<=limit,'ARCHIVE_MEMBER')
    return tar.extractfile(item).read()


def read_archive(path,configs,blobs,diffs,alternate=None):
    # No filesystem extraction. Accept Docker saves and content-addressed OCI members.
    with tarfile.open(path,'r:*') as tar:
        names=set()
        total=0
        for entry in tar:
            total+=entry.size
            check(entry.name not in names and len(names)<4096 and total<=2048*M,'ARCHIVE_LIMIT')
            names.add(entry.name)
        for name in names:
            if name.startswith('blobs/sha256/') and 'sha256:'+name.split('/')[-1] in blobs:
                data=member(tar,name)
                key='sha256:'+sha(data)
                if key in blobs:
                    blobs[key]=data
        if 'manifest.json' not in names:
            return
        for image in decode(member(tar,'manifest.json',M)):
            raw=member(tar,image['Config'],M)
            key='sha256:'+sha(raw)
            if key not in configs:
                # Older tags can supply individual layers, never another image's approval.
                if alternate is not None:
                    ids=decode(raw).get('rootfs',{}).get('diff_ids',[])
                    if len(ids)==len(image['Layers']):
                        for did,name in zip(ids,image['Layers']):
                            if did not in diffs and did not in alternate:
                                alternate[did]=(path,name)
                continue
            ids=decode(raw)['rootfs']['diff_ids']
            check(len(ids)==len(image['Layers'])==configs[key],'ARCHIVE_COUNT')
            for name,did in zip(image['Layers'],ids):
                data=layer(member(tar,name))
                check('sha256:'+sha(data)==did,'ARCHIVE_DIFFID')
                diffs.setdefault(did,data)
            blobs[key]=raw


def remaining(images,blobs,diffs,configs_only=False):
    ops={}
    for ref,m in images.items():
        if ref=='base':
            continue
        config=m['config']['digest']
        cfg=blobs[config]
        ids=decode(cfg)['rootfs']['diff_ids'] if cfg else [None]*len(m['layers'])
        check(len(ids)==len(m['layers']),'DIFF_COUNT')
        for index,d in enumerate([m['config'],*m['layers']]):
            k=d['digest']
            if (index and (configs_only or ids[index-1] in diffs)) or blobs[k] is not None:
                continue
            check(ref.startswith(PREFIX) and re.fullmatch('[a-z0-9-]+@sha256:[a-f0-9]{64}',ref[len(PREFIX):])
                  and re.fullmatch('sha256:[a-f0-9]{64}',k),'TARGET')
            ops.setdefault(k,dict(image=ref,size=d['size']))
    return ops


def collect(report,images,out,classification):
    configs={m['config']['digest']:len(m['layers']) for m in images.values()}
    blobs={d['digest']:None for m in images.values() for d in [m['config'],*m['layers']]}
    diffs={}
    base=images['base']
    key=base['config']['digest']
    a=report['groups'][key]['archive']
    path=Path(a['path'])
    check(digest(path)==a['sha256'],'BASE_ARCHIVE')
    read_archive(path,configs,blobs,diffs)
    check(blobs[key] is not None,'BASE_CONFIG')
    # Authenticate the compressed-to-uncompressed mapping by the pinned base manifest/config.
    inherited={d['digest']:did for d,did in zip(base['layers'],decode(blobs[key])['rootfs']['diff_ids'])}
    for k,names in report['cache'].items():
        for name in names:
            if '#' in name:
                continue
            p=Path(name)
            if p.is_file() and digest(p)==k[7:]:
                blobs[k]=p.read_bytes()
                break
    classes=defaultdict(list)
    alternate={}
    # Use only the previous local classification. Rehydrate archives and exact blobs
    # by content without repeating filesystem discovery or reading unrelated files.
    retained=decode(classification.read_bytes())
    candidates={name for kind in ('archive-reused','other-archive','blob')
                for name in retained['classes'].get(kind,[])}
    for name in sorted(candidates):
        p=Path(name)
        if not p.is_file() or p.resolve()!=p or p==path:
            classes['absent-or-linked'].append(name)
            continue
        if p.stat().st_size>2048*M:
            classes['oversize'].append(name)
            continue
        if p.name.endswith(('.tar','.tar.gz','.tgz','.oci','.tar.xz','.tar.zst')):
            before=len(diffs),sum(x is not None for x in blobs.values())
            try:
                read_archive(p,configs,blobs,diffs,alternate)
                kind='archive-reused' if before!=(len(diffs),sum(x is not None for x in blobs.values())) else 'other-archive'
            except (tarfile.TarError,ValueError,KeyError,TypeError,EOFError,OSError):
                kind='unresolved-archive' if re.search('image|oci|docker|gateway|reader|backend|mediator',p.name,re.I) else 'other'
        else:
            kind='other'
            if p.stat().st_size<=128*M:
                raw=p.read_bytes()
                k='sha256:'+sha(raw)
                if k in blobs:
                    blobs[k]=raw
                    kind='blob'
                elif any(key.encode() in raw or key[7:].encode() in raw for key in configs if key!=base['config']['digest']):
                    kind='review-child-evidence' if re.search(rb'"(artifacts|matches|nativeOrWasm|sbomSha256)"',raw) else 'metadata'
                elif sha(raw) in g['PINS'].values():
                    kind='known-base'
                elif base['config']['digest'][7:].encode() in raw:
                    kind='base-related'
                elif b'"schemaVersion"' in raw and b'"built"' in raw:
                    kind='db-metadata'
                elif b'"imageID"' in raw:
                    kind='other-image'
        classes[kind].append(name)
    save(out/'classification.json',dict(classes=classes,alternateLayerCandidates=len(alternate)))
    print('Local classification', {k:len(x) for k,x in classes.items()})
    check(not classes['review-child-evidence'] and not classes['unresolved-archive'],'RECONCILE_CANDIDATES_FIRST')
    for k,raw in blobs.items():
        if raw is not None:
            check('sha256:'+sha(raw)==k,'CACHE_DRIFT')
    return blobs,diffs,inherited,alternate


def sdk(operator):
    exe=shutil.which('gcloud')
    root=Path(exe).resolve().parents[1] if exe else Path.home()/'google-cloud-sdk'
    if not (root/'lib/gcloud.py').is_file():
        root=Path(input('Existing Google Cloud SDK directory: ')).resolve(strict=True)
    lib=root/'lib'
    check((lib/'gcloud.py').is_file(),'SDK_PATH')
    sys.path[:0]=[str(lib/'third_party'),str(lib)]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials import store
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2.credentials import Credentials
    from requests import Session
    cfg=properties.VALUES
    check(cfg.core.account.Get()==operator and not any(x.Get() for x in
          (cfg.auth.impersonate_service_account,cfg.auth.access_token_file,cfg.auth.credential_file_override))
          and not cfg.auth.disable_ssl_validation.GetBool() and not cfg.core.log_http.GetBool(),'DIRECT_OWNER')
    cred=store.LoadIfEnabled(allow_account_impersonation=False)
    check(isinstance(cred,Credentials) and getattr(cred,'account','') in ('',None,operator),'ACCOUNT')
    auth=AuthorizedSession(cred,max_refresh_attempts=0)
    plain=Session()
    auth.trust_env=plain.trust_env=False
    return auth,plain


def fetch(sessions,k,op):
    url='https://'+HOST+'/v2/'+op['image'].split('@')[0].split('/',1)[1]+'/blobs/'+k
    authenticated=True
    for hop in range(4):
        session=sessions[0 if authenticated else 1]
        with session.get(url,allow_redirects=False,stream=True,timeout=(10,40),
                         headers={'Accept-Encoding':'identity'}) as r:
            if r.status_code==200:
                data=r.raw.read(op['size']+1)
                check(len(data)==op['size'] and 'sha256:'+sha(data)==k,'BLOB_MISMATCH')
                return data
            if r.status_code==403:
                code=recovery['reason'](r.raw.read(65536)) if authenticated else 'STORAGE_REDIRECT_DENIED'
                print('HTTP 403',code,flush=True)
                raise PermissionError(code)
            check(hop<3 and r.status_code in (302,307),'REGISTRY_HTTP_'+str(r.status_code))
            dest=r.headers['Location']
            check(not re.search(r'[\x00-\x20\\]',dest),'REDIRECT')
            url=urljoin(url,dest)
            u=urlsplit(url)
            check(u.scheme=='https' and not u.fragment and
                  (u.netloc=='storage.googleapis.com' or authenticated and u.netloc==HOST),'REDIRECT_SCOPE')
            authenticated=u.netloc==HOST


def archive(path,config,layers):
    with tarfile.open(path,'w') as tar:
        def put(name,raw):
            entry=tarfile.TarInfo(name)
            entry.size=len(raw)
            tar.addfile(entry,io.BytesIO(raw))
        filename=sha(config)+'.json'
        put(filename,config)
        names=[]
        for i,data in enumerate(layers):
            names.append(str(i)+'/layer.tar')
            put(names[-1],data)
        put('manifest.json',encode([dict(Config=filename,RepoTags=[],Layers=names)]))


def inventory(data,lower):
    native={}
    markers=[]
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tar:
        for item in tar:
            name=c['safe_path'](item.name)
            if Path(name).name.startswith('.wh.'):
                if lower:
                    check(name.endswith('/.wh..wh..opq') and (name.startswith('app/') or
                          name.split('/')[0] in ('dev','sys','proc')),'UNEXPECTED_WHITEOUT')
                markers.append(name)
                continue
            if lower:
                check(name.startswith('app/') or item.isdir() and name in {'app','etc','dev','proc','sys'},
                      'UNEXPECTED_ADDITION')
                check(not item.mode & 0o6000,'PRIVILEGED_FILE')
            if item.isfile():
                stream=tar.extractfile(item)
                magic=stream.read(4)
                if magic.startswith(b'MZ') or magic in (b'\x7fELF',b'\0asm',b'\xfe\xed\xfa\xcf',b'\xcf\xfa\xed\xfe') or re.search(
                        r'\.(node|so(\.[\w.]+)?|dll|dylib|wasm|a|exe)$',name):
                    native[name]=sha(magic+stream.read())
    return dict(native=native,whiteouts=markers)


class Tools:
    def __init__(self,work,report):
        self.work=work
        user=pwd.getpwnam('bajuto-dev')
        self.gid=user.pw_gid
        self.cmd=['/usr/bin/unshare','--net','--','/usr/bin/setpriv','--reuid='+str(user.pw_uid),
                  '--regid='+str(user.pw_gid),'--clear-groups','--no-new-privs','--']
        self.share(work,0o710)
        for name in ('grype','syft'):
            target=work/name
            shutil.copyfile(report['pinned'][name],target)
            check(digest(target)==g['PINS'][name],'TOOL_PIN')
            self.share(target,0o550)
        scratch=work/'scratch'
        scratch.mkdir()
        os.chown(scratch,user.pw_uid,user.pw_gid)
        self.env=dict(HOME=str(scratch),TMPDIR=str(scratch),PATH='/usr/bin:/bin',LC_ALL='C',
            SYFT_CHECK_FOR_APP_UPDATE='false',SYFT_FILE_METADATA_SELECTION='all',
            SYFT_FILE_METADATA_DIGESTS='sha256',GRYPE_CHECK_FOR_APP_UPDATE='false',
            GRYPE_DB_AUTO_UPDATE='false',GRYPE_DB_VALIDATE_BY_HASH_ON_START='true',
            GRYPE_DB_MAX_ALLOWED_BUILT_AGE='48h',GRYPE_DB_CACHE_DIR=str(work/'db'))
        self.db=self.database(report)

    def share(self,path,mode=0o440):
        os.chown(path,0,self.gid)
        path.chmod(mode)

    def run(self,name,*args):
        result=subprocess.run(self.cmd+[str(self.work/name),*map(str,args)],env=self.env,cwd=self.work,
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=300)
        check(result.returncode==0 and 0<len(result.stdout)<=128*M,'OFFLINE_'+name.upper()+'_'+args[0].upper().split(':')[0])
        return result.stdout

    def database(self,report):
        import sqlite3
        paths=[Path('/home/bajuto-dev/.cache/grype/db/6/vulnerability.db'),Path.home()/'.cache/grype/db/6/vulnerability.db']
        for root in (() if hasattr(self,'repair_database') else map(Path,report['roots'])):
            if root.is_dir() and root.resolve()==root and 'containerd' not in str(root):
                paths.extend(root.glob('**/6/vulnerability.db'))
        pin_required=recovery['DB']
        if hasattr(self,'repair_database'):
            path,pin_required=self.repair_database
            paths=[path]
        dest=self.work/'db'
        dest.mkdir()
        self.share(dest,0o750)
        seen=set()
        for path in dict.fromkeys(paths):
            if not path.is_file() or path.resolve()!=path:
                continue
            pin=digest(path)
            if pin!=pin_required or pin in seen:
                continue
            seen.add(pin)
            folder=dest/'6'
            if folder.exists():
                shutil.rmtree(folder)
            folder.mkdir()
            self.share(folder,0o750)
            for f in path.parent.iterdir():
                if f.is_file() and not f.is_symlink() and (f==path or f.suffix in ('.json','.checksum','.sha256')):
                    shutil.copyfile(f,folder/f.name)
                    self.share(folder/f.name)
            self.file=folder/path.name
            self.pin=pin
            check(digest(self.file)==pin,'DATABASE_COPY')
            try:
                status=decode(self.run('grype','db','status','-o','json'))
                check(Path(status['path']).resolve()==self.file,'DATABASE_PATH')
                state=g['database'](status,utc())
                check(state['status']=='current','DATABASE_FRESHNESS')
                check(not status.get('error') and (status.get('checksum') or
                      (folder/'import.json').is_file()),'NO_DB_CHECKSUM')
                with sqlite3.connect('file:'+str(self.file)+'?mode=ro&immutable=1',uri=True) as con:
                    check(con.execute('pragma quick_check').fetchall()==[('ok',)],'DATABASE_INTEGRITY')
                self.until=datetime.fromisoformat(state['exclusiveEnd'])
                check(digest(self.file)==pin and self.until>utc()+timedelta(minutes=40),'DATABASE_WINDOW')
                return status
            except (ValueError,KeyError,sqlite3.Error) as exc:
                print('DB candidate HOLD',pin[:12],v['failure_label'](exc))
        raise ValueError('NO_VERIFIED_CURRENT_DATABASE')


def supplement(sbom,base):
    packages={(p['name'],p['version']):p for p in base['artifacts'] if p['type']=='deb'}
    check(packages and base['distro']['id']=='debian','BASE_SUPPLEMENT')
    existing=[p for p in sbom['artifacts'] if p['type']=='deb']
    check(all(p==packages.get((p['name'],p['version'])) for p in existing),'DEB_CONFLICT')
    check(sbom.get('distro') in ({},None,base['distro']),'DISTRO_CONFLICT')
    extra=[p for p in packages.values() if p not in existing]
    rows=sbom['artifacts']+extra
    check(len({p['id'] for p in rows})==len(rows),'PACKAGE_ID')
    return dict(sbom,distro=base['distro'],artifacts=rows)


def findings(groups,report,role,previous):
    for row in report['matches']:
        vuln,pkg=row['vulnerability'],row['artifact']
        identity=[vuln['id'],vuln.get('namespace'),vuln['severity'],pkg['name'],pkg['version'],
                  pkg['type'],vuln.get('fix')]
        key=sha(encode(identity))
        item=groups.setdefault(key,dict(identity=identity,roles=[],historical=key in previous,
            off='PENDING',candidate='PENDING',exposure=None,mitigation=None,owner=None,expiry=None))
        if role not in item['roles']:
            item['roles'].append(role)


def scan_one(out,tools,role,ref,m,base,basecfg,basefiles,basebom,config,layers,context,shared):
    cfg=decode(config)
    count=v['config_bindings'](m,cfg,base,basecfg,role)
    records=[]
    for i,(raw,did) in enumerate(zip(layers,cfg['rootfs']['diff_ids'])):
        check('sha256:'+sha(raw)==did,'FINAL_DIFFID')
        shared_key=(did,i>=count)
        if shared_key not in shared:
            shared[shared_key]=inventory(raw,i>=count)
        records.append(shared[shared_key])
    folder=out/role
    folder.mkdir()
    save(folder/'config.json',config)
    path=tools.work/(role+'.tar')
    archive(path,config,layers)
    files,markers=overlay['image_files'](path,decode,c['safe_path'])
    v['inherited_inventory'](files,basefiles)
    app={k:val for k,val in files.items() if k not in basefiles}
    check(app and all(k.startswith('app/') for k in app),'APP_SCOPE')
    v['verify_role_links'](app)
    check(markers==[x for record in records for x in record['whiteouts']],'WHITEOUTS')
    for name,val in context.items():
        check(app.get(name)==('sha256',val),'PACKAGED_INPUT')
    check(all(k in context or k.startswith('app/node_modules/') for k in app),'UNEXPECTED_COPY')
    record=dict(image=ref,archiveSha256=digest(path),configSha256=sha(config),files=files,
                diffIDs=cfg['rootfs']['diff_ids'],layers=records,whiteouts=markers)
    save(folder/'file-inventory.json',record)
    tools.share(path)
    syft=tools.run('syft','scan','--from','docker-archive',path,'--scope','squashed','-o','syft-json')
    save(folder/'syft.json',syft)
    sbom=decode(syft)
    source=sbom['source']['metadata']['userInput']
    check(source in (str(path),'docker-archive:'+str(path)) and sbom['descriptor']['name']=='syft','SBOM_INPUT')
    scanner['verify_sbom'](syft,source,m['config']['digest'])
    c['reconcile'](files,{k:('base' if k in basefiles else role,val) for k,val in files.items()},sbom)
    corrected=encode(supplement(sbom,basebom))
    scanfile=tools.work/(role+'.json')
    save(scanfile,corrected)
    tools.share(scanfile)
    save(folder/'grype-input.json',corrected)
    check(utc()<tools.until and digest(tools.file)==tools.pin,'DB_DRIFT')
    raw=tools.run('grype','sbom:'+str(scanfile),'-o','json')
    save(folder/'grype.json',raw)
    check(digest(scanfile)==sha(corrected) and digest(tools.file)==tools.pin and utc()<tools.until,'SCAN_DRIFT')
    identity=scanner['db_metadata'](tools.db,utc())
    summary=v['verify_grype_result'](scanner,dict(decode=decode),corrected,raw,source,sha(config),tools.db,identity)
    save(folder/'verified.json',dict(summary,rawSyft=sha(syft),dbSHA256=tools.pin,
         inventory=digest(folder/'file-inventory.json'),subject=ref,expiry=tools.until.isoformat()))
    return decode(raw)


def source_files(job,hold,*,repair=False):
    path=job/'source.tgz'
    check(digest(path)==hold['archive'],'SOURCE_ARCHIVE')
    roles={}
    with tarfile.open(path,'r:gz') as tar:
        for role in (('mediator','gateway') if repair else v['ORDER']):
            data=member(tar,role+'/deployment/four-role/Dockerfile.'+role,M).decode()
            lines=data.splitlines()
            final=lines[max(i for i,l in enumerate(lines) if l.startswith('FROM '))+1:]
            copies={}
            for line in final:
                if not line.startswith('COPY ') or '--from=' in line:
                    continue
                src,dst=decode(line[line.index('['):])
                check(dst.startswith('/app/') and dst[1:] not in copies,'COPY_TARGET')
                copies[dst[1:]]=sha(member(tar,role+'/'+src,32*M))
            check('app/deployment/four-role/source-provenance.json' in copies,'CONTEXT')
            roles[role]=copies
    return roles


def reuse_layers(images,blobs,diffs,alternate):
    # An untrusted cache index only suggests candidates. Actual bytes must match the
    # uncompressed digest in the child config authenticated by the signed manifest.
    by_path=defaultdict(dict)
    for m in images.values():
        ids=decode(blobs[m['config']['digest']])['rootfs']['diff_ids']
        for did in ids:
            if did in alternate and did not in diffs:
                path,name=alternate[did]
                by_path[path][did]=name
    for path,entries in by_path.items():
        with tarfile.open(path,'r:*') as tar:
            for did,name in entries.items():
                data=layer(member(tar,name))
                check('sha256:'+sha(data)==did,'ALTERNATE_DIFFID')
                diffs[did]=data


def acquire(out,images,blobs,diffs,inherited,operator,allowed,alternate,roles=None,batch=None,first=None):
    sessions=None
    cache=out/'blobs'
    cache.mkdir()
    actual={}
    try:
        for phase in ('configs','layers'):
            if phase=='layers':
                for ref,m in images.items():
                    cfg=decode(blobs[m['config']['digest']])
                    if roles is not None and ref!='base':
                        base=images['base']
                        v['config_bindings'](m,cfg,base,decode(blobs[base['config']['digest']]),roles[ref])
                    ids=cfg['rootfs']['diff_ids']
                    check(len(ids)==len(m['layers']),'DIFF_COUNT')
                    for d,did in zip(m['layers'],ids):
                        k=d['digest']
                        check(k not in inherited or inherited[k]==did,'INHERITED_DIFFID')
                        if k in inherited:
                            check(did in diffs,'BASE_LAYER')
                        elif blobs[k] is not None and did not in diffs:
                            data=layer(blobs[k])
                            check('sha256:'+sha(data)==did,'CACHED_DIFFID')
                            diffs[did]=data
                reuse_layers(images,blobs,diffs,alternate)
            ops=remaining(images,blobs,diffs,phase=='configs')
            check(all(allowed.get(k)==op for k,op in ops.items()),'READ_SET_DRIFT')
            save(out/(phase+'.json'),ops)
            print(phase,len(ops),'GETs',sum(x['size'] for x in ops.values()),'bytes',flush=True)
            for k in sorted(ops,key=lambda x:x!=first):
                op=ops[k]
                if not batch and not sessions:
                    sessions=sdk(operator)
                check(k not in actual,'DUPLICATE_GET')
                save(cache/(k[7:]+'.intent'),op)
                data=batch.fetch(k,op) if batch else fetch(sessions,k,op)
                save(cache/k[7:],data)
                blobs[k]=data
                actual[k]=op
    finally:
        if sessions:
            for session in sessions:
                session.close()
        save(out/'completed-reads.json',actual)


def approve(plan,out,batch):
    pin=save(out/'plan.json',plan)
    print('Private plan',out/'plan.json',pin,flush=True)
    print('Config first. Exclude any layer subsequently matched by authenticated diffID.')
    print('Read the plan privately before approving. Empty input stops with no Cloud access.')
    print('Conditional unique GETs',len(plan['allowed']),'maximum bytes',plan['bytes'],
          'DB SHA256',plan['db'],'expires',plan['expiry'])
    print('Fresh scope only. Confirm no pending operations, verified same active Free Trial, exclusive control and safe unlink.')
    print('One link on bajuto-step05-synth, enable only billingbudgets.googleapis.com there if disabled.')
    print('Reuse or create only missing INR 1140 monthly project gross owner alert at 50/100%.')
    print('Retain API and alert. Unlink this link on success or failure. Five-minute bootstrap limit.')
    print('Review costs and evidence before consent:',plan['billing']['costUSD'])
    print('Confirm prior gross costs settled, gross forecast including transfer and pending below USD 12, USD 6/12 alerts, stop at 12, reserve 3, ceiling 15.')
    print('30 min execution, 10 min cleanup. Consent expires',plan['consentBefore'])
    print('Permission artifactregistry.repositories.downloadArtifacts on bajuto-step05-synth-images only.')
    print('Approve the billing packet, conditional reads and offline child inventory, Syft and Grype. No runtime approval.')
    phrase='EXECUTE G2 '+pin[:16]
    check(input('Yasmin: type '+phrase+' or Enter to stop: ')==phrase,'NO_CONSENT')
    start=utc()
    check(start<datetime.fromisoformat(plan['consentBefore']),'CONSENT_EXPIRED')
    stop=start+timedelta(minutes=30)
    check(stop+timedelta(minutes=10)<min(END,datetime.fromisoformat(plan['expiry'])),'WINDOW')
    save(out/'approval.json',dict(plan=pin,utc=start.isoformat(),until=stop.isoformat(),
         recoveryBy=(stop+timedelta(minutes=10)).isoformat(),phrase=phrase))
    batch.stop,batch.recover=stop,stop+timedelta(minutes=10)
    signal.alarm(1800)


def main(home,work):
    check(os.geteuid()==0 and sys.stdin.isatty() and sys.stdout.isatty(),'OWNER_WSL_TERMINAL')
    check(utc()+timedelta(minutes=40)<END,'AUTHORITY_EXPIRED')
    report_path,=home.glob('step05-review-*/g2-review-4pd8kp07.json')
    root=report_path.parent
    report=g['bound'](report_path,REPORT)
    check(report['amendment']==g['AMENDMENT'] and report['decisionHash']==g['DECISION']
          and report['hold']==g['HOLD'] and report['receipt']==g['RECEIPT']
          and digest(Path(report['decision']))==g['DECISION'],'RETAINED_DECISION')
    hold_path,=[x for x in root.glob('hosted-HOLD-*.json') if digest(x)==g['HOLD']]
    hold=g['bound'](hold_path,g['HOLD'])
    images=g['subjects'](root,hold)
    job=root/'build-7674783913-7710136757'
    packet=g['bound'](job/'packet.json',hold['packet'])
    operator=packet['operator']
    check(len(images)==5 and report['source']==hold['archive'],'PROJECT')
    resume=root/('resume-g2-'+REPORT[:16]+'.claimed')
    import fcntl
    claim=root/('command-g2-'+REPORT[:16]+'.claimed')
    lock=(root/'command-g2.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if claim.exists():
        return command['Command'](globals(),root,job,operator).recover_only(claim)
    contexts=source_files(job,hold)
    base=images['base']
    basekey=base['config']['digest']
    basebom=g['bound'](Path(report['pinned']['baseSBOM']),g['PINS']['baseSBOM'])
    prior=g['bound'](Path(report['pinned']['priorBaseReport']),g['PINS']['priorBaseReport'])
    check(basebom['source']['metadata']['imageID']==basekey,'BASE_SBOM')
    roles={x['spec']['template']['spec']['containers'][0]['image']:role for role,x in hold['privateOff'].items()}
    check(set(roles)==set(images)-{'base'} and set(roles.values())==set(contexts),'SUBJECT_ROLE')
    for ref in roles:
        group=report['groups'][images[ref]['config']['digest']]
        check(not group['sboms'] and not group['reports'] and not group.get('inventory'),'RETAINED_CHILD')
    marker=root/('runtime-g2-'+REPORT[:16]+'.claimed')
    check(utc()+timedelta(minutes=40)<recovery['END'],'DB_EXPIRED')
    out=Path(tempfile.mkdtemp(dir=root,prefix='runtime-g2-'))
    print('Private evidence',out.name,flush=True)
    completed={m['config']['digest']:None for m in images.values()}
    original,first=recovery['reconcile'](globals(),marker,completed,roles,operator)
    classification=root/decode(marker.read_bytes())['directory']/'classification.json'
    blobs,diffs,inherited,alternate=collect(report,images,out,classification)
    blobs.update({k:v for k,v in completed.items() if v is not None})
    basecfg=decode(blobs[basekey])
    check(basekey=='sha256:ae42088a109cae993713a5fe4f264a1433fbc83f6ddedb9e1ec37b5ffaba15df','BASE_PIN')
    basefiles,_=overlay['image_files'](Path(report['groups'][basekey]['archive']['path']),decode,c['safe_path'])
    c['reconcile'](basefiles,{k:('base',val) for k,val in basefiles.items()},basebom)
    check(shutil.disk_usage(work).free>2*1024*M,'SCRATCH_CAPACITY')
    tools=Tools(work,report)
    tools.until=min(tools.until,recovery['END'])
    check(tools.pin==recovery['DB'],'DB_DRIFT')
    allowed={k:op for k,op in remaining(images,blobs,diffs).items() if k not in inherited}
    check(all(report['uncached'].get(k,{}).get('size')==op['size'] and
              op['image'] in report['uncached'][k]['images'] for k,op in allowed.items()),'OUTSIDE_DISCOVERY')
    check(all(original.get(k)==op for k,op in allowed.items()),'PLAN_EXPANSION')
    total=sum(x['size'] for x in allowed.values())
    check(total<=22145375 and len(allowed)<=383,'DISCOVERY_BOUND')
    batch=command['Command'](globals(),out,job,operator)
    billing=batch.packet(resume,marker,original,first)
    plan=dict(report=REPORT,decision=g['DECISION'],hold=g['HOLD'],operator=operator,subjects=roles,
              allowed=allowed,bytes=total,db=tools.pin,status=tools.db,expiry=tools.until.isoformat(),
              previousClaim=digest(marker),firstDenied=first,billing=billing,
              stopUSD=12,reserveUSD=3,ceilingUSD=15,consentBefore=(utc()+timedelta(minutes=10)).isoformat(),
              classification=digest(out/'classification.json'),script=digest(Path(__file__).resolve()),
              scans='one Syft and one corrected-input Grype per uncovered child config only',
              permission='artifactregistry.repositories.downloadArtifacts',toolPins=g['PINS'])
    approve(plan,out,batch)
    save(claim,dict(directory=out.name,approval=digest(out/'approval.json')))
    try:
        if allowed:
            batch.bootstrap()
        acquire(out,images,blobs,diffs,inherited,operator,allowed,alternate,roles,batch,first)
    finally:
        try:
            batch.cleanup()
        finally:
            if batch.sessions:
                for session in batch.sessions:
                    session.close()
    previous,groups,shared,done,failures={},{},{},{},{}
    findings(previous,prior,'historical',{})
    for ref,role in roles.items():
        m=images[ref]
        key=m['config']['digest']
        try:
            if key not in done:
                config=blobs[key]
                layers=[]
                for d,did in zip(m['layers'],decode(config)['rootfs']['diff_ids']):
                    if did not in diffs:
                        data=layer(blobs[d['digest']])
                        check('sha256:'+sha(data)==did,'DOWNLOADED_DIFFID')
                        diffs[did]=data
                    layers.append(diffs[did])
                done[key]=scan_one(out,tools,role,ref,m,base,basecfg,basefiles,basebom,config,layers,contexts[role],shared)
            findings(groups,done[key],role,previous)
        except (ValueError,KeyError,TypeError,OSError,tarfile.TarError) as exc:
            failures[role]=v['failure_label'](exc)
    record=dict(decision="HOLD" if failures else "PENDING_OWNER_REVIEW",db=tools.pin,expiry=tools.until.isoformat(),plan=digest(out/'plan.json'),groups=groups,failures=failures,
                completed={role:digest(out/role/'verified.json') for role in roles.values()
                           if (out/role/'verified.json').exists()},
                runtimeApproved=False,deploymentAllowed=False,activationAllowed=False)
    check(utc()<tools.until,"DB_EXPIRED")
    result=save(out/'risk-review.json',record)
    print('G2 technical evidence',len(record['completed']),'/4','grouped findings',len(groups),
          'failures',failures,'risk-review SHA256',result,'RUNTIME HOLD')
    check(not failures and len(record['completed'])==4,'INCOMPLETE')


if __name__=='__main__':
    import traceback
    os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='step05-g2-',dir='/var/tmp') as tmp:
            try:
                signal.signal(signal.SIGALRM,lambda *_:sys.exit('HOLD TIME_LIMIT'))
                main(Path.home(),Path(tmp))
            finally:
                signal.alarm(0)
    except (Exception,KeyboardInterrupt) as exc:
        sys.exit('HOLD '+v['failure_label'](exc)+' '+str([(x.name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]))
