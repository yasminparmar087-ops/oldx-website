"""7673827500. Offline provider-rooted build evidence only, never signing or release authority."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import os

ROOT=Path(__file__).resolve().parents[1]
PACKET='91bf57be5b2dce7feb3facbebbdc30bfb1710a96ff432781829008edb362f5c2'
KEY='f210fd55df9c83fccc07bbd10c615ebcf695da79f6a2a3213abc4ad0f89e9877'
TOOLS={
    '/usr/bin/openssl':'5b85653f2ecdbec051d060903dc86557311f6ebe3f4c33afe57fbeef02f97bce',
    '/usr/lib/x86_64-linux-gnu/libcrypto.so.3':'2785b623b3867b92d9c996b65b475a2e7ea048fd62155b80db5fbc1ead88b05e',
    '/usr/bin/python3':'6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'}
BASE_JOB='9731857c-c455-4fd8-8cd6-f850bc0ae081'
BASE_PINS={'build.json':'a1406947a79877d208cdec7d3da2656f2d3ff0e22940992910aecbeb42fa47f7',
           'exact-request.json':'10e6cdeaffb7a7ec55b0583920a938ca7765da24c3bf8259490768e3f0c51ab3',
           'provenance.json':'f79e5856cc06ba6651acc8d3b6f095ed637a3b7c7727ec9be15c84c1a655165c',
           'manifest.json':'c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3',
           'config.json':'ae42088a109cae993713a5fe4f264a1433fbc83f6ddedb9e1ec37b5ffaba15df'}


def need(ok):
    if not ok:
        raise ValueError('UNVERIFIED')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path,pin):
    raw=path.read_bytes()
    need(sha(raw)==pin)
    return raw


def helper(name,pin):
    path=ROOT/'scripts'/name
    scope={'__file__':str(path),'__name__':'offline'}
    exec(compile(pinned(path,pin),str(path),'exec'),scope)
    return scope


def load():
    need(set(os.environ)<={"PATH","LC_ALL","LC_CTYPE"})
    for path,pin in TOOLS.items():
        pinned(Path(path),pin)
    need(Path(sys.executable).samefile('/usr/bin/python3'))
    key=pinned(ROOT/'deployment/four-role/a3v-google-hosted-worker-v1.pem',KEY)
    policy=helper('step05-a3v-managed-provenance.py','8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c')
    return policy,key


def base(directory):
    p,key=load()
    raw={name:pinned(directory/name,pin) for name,pin in BASE_PINS.items()}
    v=helper('step05-v2-verify-built-base.py','8f0440baa89e507ac34fc896b98855adbd41cb793e7c9f3e6131802fc3b07616')
    statement=p['authenticated_statement'](p['decode'](raw['provenance.json']),key)
    build=p['decode'](raw['build.json'])
    need(build['id']==BASE_JOB)
    v['verify_artifact'](p,statement,p['decode'](raw['exact-request.json']),build,raw['manifest.json'],raw['config.json'])
    return dict(job=BASE_JOB,inputs=BASE_PINS,statement=sha(json.dumps(statement,sort_keys=True).encode()))


def check_external(ext,source,resolved):
    need(isinstance(ext,dict) and set(ext)=={'buildConfig','substitutions','gcsPath'}
         and ext['substitutions']=={})
    path=ext['gcsPath']
    need(isinstance(path,dict) and set(path)=={'bucket','object','generation'})
    generation=path['generation']
    need(type(generation) is int and 0<generation<2**63)
    need(source==resolved and source['generation']==str(generation)
         and all(isinstance(path[k],str) and path[k]==source[k] for k in ('bucket','object')))


def check_hashes(groups,source_uri,archive,raw):
    need(isinstance(groups,dict) and set(groups)=={source_uri})
    group=groups[source_uri]
    need(isinstance(group,dict) and set(group)=={'fileHash'})
    rows=group['fileHash']
    need(isinstance(rows,list) and len(rows) in (1,2))
    expected={'SHA256':base64.b64encode(bytes.fromhex(archive)).decode()}
    if len(rows)==2:
        # Supplementary checksum only. raw already passed the packet SHA256 pin.
        expected['MD5']=base64.b64encode(hashlib.md5(raw,usedforsecurity=False).digest()).decode()
    for row in rows:
        need(isinstance(row,dict) and set(row)=={'type','value'})
        kind=row['type']
        need(isinstance(kind,str) and kind in expected and row['value']==expected.pop(kind))
    need(not expected)


def claims(p,prior,s,req,build,tag,digest,archive,raw):
    pred=s['predicate']
    definition=pred['buildDefinition']
    details=pred['runDetails']
    meta=details['metadata']
    need(s['_type'] in ('https://in-toto.io/Statement/v0.1','https://in-toto.io/Statement/v1')
         and s['predicateType']==p['PREDICATE'] and details['builder']['id']==p['BUILDER']
         and definition['buildType']==p['BUILD_TYPE'])
    expected={i['name']:i['digest'] for i in build['results']['images']}
    matched={}
    for row in s['subject']:
        name=row['name'].removeprefix('https://')
        need(name in expected and name not in matched and row['digest']=={'sha256':expected[name][7:]})
        matched[name]=expected[name]
    need(matched.get(tag)=='sha256:'+digest and (len(matched)==1 or matched==expected))
    need(meta['invocationId'] in ['https://cloudbuild.googleapis.com/v1/projects/'+project+
         '/locations/asia-south1/builds/'+build['id'] for project in ('bajuto-step05-synth','888378486197')]
         and meta['startedOn']==build['startTime'] and meta['finishedOn']==build['finishTime'])
    sa=req['serviceAccount']
    need(definition['internalParameters']==dict(systemSubstitutions=dict(BUILD_ID=build['id'],
         LOCATION='asia-south1',PROJECT_NUMBER='888378486197',SERVICE_ACCOUNT=sa,SERVICE_ACCOUNT_EMAIL=sa.split('/')[-1])))
    ext=definition['externalParameters']
    check_external(ext,req['source']['storageSource'],build['sourceProvenance']['resolvedStorageSource'])
    cfg=p['decode'](p['decode_base64'](ext['buildConfig']))
    need(set(cfg)<=set(req)|{'sourceProvenance'} and
         all(cfg[k]==req[k] for k in (set(cfg)&set(req))-{'options','steps'}))
    need(prior['step_ok'](cfg['steps'],build['steps'],req['steps']) and
         all(prior['opt_ok'](o,req['options']) for o in (cfg['options'],build['options'])))
    source=req['source']['storageSource']
    proof=cfg['sourceProvenance']
    need(proof==build['sourceProvenance'] and proof['resolvedStorageSource']==source)
    uri='gs://'+source['bucket']+'/'+source['object']
    check_hashes(proof['fileHashes'],uri+'#'+source['generation'],archive,raw)
    workers={step['name'] for step in req['steps']}
    source_count=0
    for dep in definition['resolvedDependencies']:
        if dep['uri'] in (uri,uri+'#'+source['generation']):
            need(dep['digest']==dict(sha256=archive))
            source_count+=1
        else:
            hits=[w for w in workers if dep['uri'] in (w,w+'@sha256:'+w.split('@sha256:')[1])
                  and dep['digest']==dict(sha256=w.split('@sha256:')[1])]
            need(len(hits)==1)
            workers.remove(hits[0])
    need(source_count==1 and not workers)


# Separate build-only decision. The historical packet and its cutoff stay immutable.
RENEWAL=dict(checkpoint=7699079182,packet=PACKET,base=BASE_PINS['manifest.json'],
    config=BASE_PINS['config.json'],sbom='9e21aa7fcb13d3daa696a7f1490790962e0185857aef96377ba6841f23ec0fbd',
    scanner='322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b',
    db='934b2a8d3c38fa469767447e401aecb5860e99f94863c8513a009cea21f63bb1',
    built='2026-12-14T06:33:18Z',exclusiveEnd='2026-12-16T06:33:18Z',
    prior='ce237ec08adb6bc6e6a365529de13e1c65948212c56cbfbd79fee306ffd33a57',
    report='0ab235517166a2442fd1ab7d2f6a8d4320848a12e69753fe67a06d655c91f0b1',
    delta='c98bc286b93376b0c7890a7943a48c047cecb023a56de01374a85f367ca03811',
    counts=dict(Critical=0,High=10,Medium=14,Low=6,Negligible=11),
    added='Low CVE-2026-148716 libc6 2.41-12+deb13u6. DNS crash with RES_NOAAAA. No listed fix.',
    scope='One empty synthetic build and private publication only. Base import checks network disabled.',
    limitations='Keep prior 40 findings and restrictions, two unattributed actions and five unknown PAB results. No runtime or child acceptance.')


def renewal_phrase():
    return 'ACCEPT 41 BASE FINDINGS FOR BUILD ONLY '+sha(json.dumps(RENEWAL,sort_keys=True).encode())[:20]


def validate_renewal(decision,at):
    from datetime import datetime
    instant=lambda value:datetime.fromisoformat(value.replace('Z','+00:00'))
    need(isinstance(decision,dict) and decision==dict(RENEWAL,phrase=renewal_phrase(),approved=decision.get('approved')))
    need(instant(RENEWAL['built'])<=instant(decision['approved'])<=at<instant(RENEWAL['exclusiveEnd']))


FAILED_JOB='53ef108e-21de-4ad3-a4d7-eb999f5d39ca'
CLOSURE='ab58af284a25f5647d361317968412772018c949d7375aa15fc12f3ba6ac99b2'


CANCELLED_JOB='bf225735-998b-4ac7-b9bc-8a09ee693eec'


CLOCK_JOB='33dab2f3-b54a-4ac8-b5fe-67aec71fea0a'


def replacement_request(original,after_cancel=False,after_clock=False):
    # Reconstruct the only allowed changes from the historical pinned packet.
    from copy import deepcopy
    req=deepcopy(original)
    seed=[FAILED_JOB,CLOSURE,PACKET]+([CANCELLED_JOB] if after_cancel else [])
    if after_clock:
        need(after_cancel)
        seed.append(CLOCK_JOB)
    tag='r'+sha(json.dumps(seed,separators=(',',':')).encode())[:24]+'-off'
    need(len(req['images'])==len(req['steps'])==4 and req['options']['requestedVerifyOption']=='VERIFIED')
    for i,old in enumerate(req['images']):
        new=old.rsplit(':',1)[0]+':'+tag
        script=req['steps'][i]['script']
        need(new!=old and script.count(old)==1)
        req['images'][i]=new
        req['steps'][i]['script']=script.replace(old,new)
    return req


def invocation_bundle(bundle,job):
    # Selection only. The selected DSSE signature and every claim are still verified offline.
    need(job not in (FAILED_JOB,CANCELLED_JOB,CLOCK_JOB))
    urls={'https://cloudbuild.googleapis.com/v1/projects/'+project+'/locations/asia-south1/builds/'+job
          for project in ('bajuto-step05-synth','888378486197')}
    matches=[]
    for entry in (bundle.get('provenance_summary') or {}).get('provenance') or []:
        payload=entry.get('envelope',{}).get('payload','')
        if not payload:
            continue
        raw=base64.b64decode(payload+'='*(-len(payload)%4),altchars=b'-_',validate=True)
        meta=json.loads(raw).get('predicate',{}).get('runDetails',{}).get('metadata',{})
        if meta.get('invocationId') in urls:
            matches.append(entry)
    return dict(provenance_summary=dict(provenance=matches))


OCI_INDEX='application/vnd.oci.image.index.v1+json'
OCI_MANIFEST='application/vnd.oci.image.manifest.v1+json'
DOCKER_MANIFEST='application/vnd.docker.distribution.manifest.v2+json'


def platform_manifest(raw,fetch):
    # A BuildKit index authenticates both children. Only its platform supplies image layers.
    import re
    def unique(pairs):
        need(len(dict(pairs))==len(pairs))
        return dict(pairs)
    decode=lambda data:json.loads(data,object_pairs_hook=unique)
    root=decode(raw)
    need(root['schemaVersion']==2)
    if root['mediaType']!=OCI_INDEX:
        need(root['mediaType'] in (OCI_MANIFEST,DOCKER_MANIFEST) and 'manifests' not in root and
             root['layers'] and root['config'])
        return root,{}
    rows=root['manifests']
    need(len(rows)==2)
    by_platform={(d['platform']['os'],d['platform']['architecture']):d for d in rows}
    need(set(by_platform)=={('linux','amd64'),('unknown','unknown')})
    image,att=by_platform['linux','amd64'],by_platform['unknown','unknown']
    annotations=att['annotations']
    need(annotations['vnd.docker.reference.type']=='attestation-manifest' and
         annotations['vnd.docker.reference.digest']==image['digest']!=att['digest'] and
         'vnd.docker.reference.type' not in image.get('annotations',{}))
    children={}
    for kind,d in [('platform',image),('attestation',att)]:
        need(d['mediaType']==OCI_MANIFEST and re.fullmatch('sha256:[0-9a-f]{64}',d['digest'])
             and type(d['size']) is int and 0<d['size']<=4194304)
        data=fetch(kind,d['digest'])
        need(len(data)==d['size'] and 'sha256:'+sha(data)==d['digest'])
        child=decode(data)
        need(child['schemaVersion']==2 and child['mediaType']==OCI_MANIFEST and child['config']
             and child['layers'] and 'manifests' not in child)
        if kind=='platform':
            need(child['config']['mediaType']=='application/vnd.oci.image.config.v1+json' and
                 all(layer['mediaType'].startswith('application/vnd.oci.image.layer.v1.tar') for layer in child['layers']))
            platform=child
        else:
            need(all(layer['mediaType']=='application/vnd.in-toto+json' for layer in child['layers']))
            if 'subject' in child:
                need(all(child['subject'][k]==image[k] for k in ('digest','size','mediaType')))
        children[kind]=d['digest']
    return platform,children


def children(directory,retrospective=False):
    p,key=load()
    prior=helper('step05-a4c-four-signed-provenance.py','82792223d968be490acca486929fe0faca228019c57dad45040ea9ddf023f6ce')
    packet=p['decode'](pinned(directory/'packet.json',PACKET))
    req=packet['oneBuild']['body']
    raw=pinned(directory/'source.tgz',packet['source'])
    need(sha(raw)==packet['source'])
    decode=lambda name:p['decode']((directory/name).read_bytes())
    intent=decode('intent.json')
    approval=decode('approval.json')
    replacement='replacement' in approval['scope']
    if replacement:
        prior_job=approval['scope']['replacement']
        need(prior_job in (CLOSURE,CANCELLED_JOB,CLOCK_JOB) and 'baseDecision' in approval['scope'])
        req=replacement_request(req,prior_job!=CLOSURE,prior_job==CLOCK_JOB)
    generation=intent['generation']
    need(isinstance(generation,str) and generation.isascii() and generation.isdigit() and 0<int(generation)<2**63)
    req['source']['storageSource']['generation']=generation
    need(intent['request']==req and intent['requestHash']==sha(
        json.dumps(req,sort_keys=True,separators=(',',':')).encode()))
    build=decode('build.json')
    from datetime import datetime,timedelta
    instant=lambda value:datetime.fromisoformat(value.replace('Z','+00:00'))
    grant=instant(intent['grantStart'])
    dispatch=instant(intent['dispatch'])
    expiry=instant(intent['grantExpiry'])
    need(grant<=dispatch<=instant(build['createTime'])<=instant(build['startTime'])
         <=instant(build['finishTime'])<expiry<=grant+timedelta(minutes=110))
    need(expiry<=instant(packet['expiry']) and intent['packet']==PACKET
         and intent['approval']==sha((directory/'approval.json').read_bytes()))
    if 'baseDecision' in approval['scope']:
        validate_renewal(approval['scope']['baseDecision'],grant)
        need(expiry<instant(RENEWAL['exclusiveEnd']))
    else:
        need(expiry<=instant(packet['risk']['exclusiveEnd']))
    need(approval['scope']['packet']==PACKET and approval['scope']['generation']==generation
         and approval['scope']['request']==req and approval['scope']['grantStart']==intent['grantStart']
         and approval['scope']['grantExpiry']==intent['grantExpiry'])
    need(build['id']==decode('accepted.json')['id'] and p['UUID'].fullmatch(build['id']) and
         build['status']=='SUCCESS' and build['projectId']=='bajuto-step05-synth' and
         all(req[k]==build[k] for k in ('source','serviceAccount','images','timeout','queueTtl')))
    images=build['results']['images']
    need(len(images)==len(set(i['digest'] for i in images))==4 and
         sorted(i['name'] for i in images)==sorted(req['images']))
    return verified_subjects(directory,p,key,prior,req,build,images,raw,packet['source'],PACKET,replacement,retrospective)


def verified_subjects(directory,p,key,prior,req,build,images,raw,archive,packet_pin,replacement,retrospective):
    base_manifest=p['decode'](pinned(directory/'base-manifest.json',BASE_PINS['manifest.json']))
    inherited=[(x['digest'],x['size']) for x in base_manifest['layers']]
    need(inherited)
    evidence={}
    failures=[]
    for item in images:
        tag=item['name']
        folder=directory/tag.split('/')[-1].split(':')[0]
        try:
            manifest=(folder/'manifest.json').read_bytes()
            digest=sha(manifest)
            need(item['digest']=='sha256:'+digest and digest!=BASE_PINS['manifest.json'])
            platform,_=platform_manifest(manifest,lambda kind,key:(folder/(kind+'.json')).read_bytes())
            layers=[(x['digest'],x['size']) for x in platform['layers']]
            need(layers[:len(inherited)]==inherited and len(layers)>len(inherited))
            bundle=(folder/'provenance.json').read_bytes()
            entries=p['decode'](bundle)
            if replacement:
                entries=invocation_bundle(entries,build['id'])
            s=p['authenticated_statement'](entries,key)
            claims(p,prior,s,req,build,tag,digest,archive,raw)
            evidence[tag]=dict(manifest=digest,provenance=sha(bundle))
        except Exception as exc:
            if not retrospective:
                raise
            failures.append((folder.name,diagnostic(exc)))
    if failures:
        print(json.dumps(failures),file=sys.stderr)
        raise ValueError('UNVERIFIED')
    return dict(job=build['id'],packet=packet_pin,subjects=evidence,archive=archive,
                receipts={k:sha((directory/k).read_bytes()) for k in ('intent.json','accepted.json','build.json')})


def repair_request(packet,release,generation):
    import copy,re
    need(packet['release']==sha(json.dumps(release,sort_keys=True,separators=(',',':')).encode())
         and packet['archive']==release['archiveSha256'] and packet['build']==release['build']
         and packet['correctedRoles']==['mediator','gateway'] and packet['retainedRoles']==['reader','backend']
         and packet['revision']==release['revision']!=packet['routeBaseRevision']==release['routeBaseRevision']
         and re.fullmatch('[a-f0-9]{40}',packet['revision']) and re.fullmatch('r[a-f0-9]{24}',packet['run'])
         and re.fullmatch('[1-9][0-9]{0,19}',generation))
    req=copy.deepcopy(packet['build'])
    source=req['source']['storageSource']
    project='bajuto-step05-synth'
    repo='asia-south1-docker.pkg.dev/'+project+'/'+project+'-images/'
    need(source==dict(bucket=project+'-step05-v2-888378486197',object='step05/build/'+packet['archive']+'.tgz',
                      generation='VERIFIED_GENERATION_REQUIRED') and
         req['serviceAccount']=='projects/'+project+'/serviceAccounts/bajuto-step05-build@'+project+'.iam.gserviceaccount.com'
         and req['options']['requestedVerifyOption']=='VERIFIED' and
         req['images']==[repo+'oldx-c2-'+role+'-h2ah:'+packet['run']+'-route-'+packet['revision'][:12]
                         for role in packet['correctedRoles']] and
         [s['id'] for s in req['steps']]==['v2-build-mediator','v2-build-gateway'])
    source['generation']=generation
    return req


def route_repair(directory,packet_pin):
    # Called in the existing isolated verifier with the externally approved pin.
    from datetime import datetime
    p,key=load()
    prior=helper('step05-a4c-four-signed-provenance.py','82792223d968be490acca486929fe0faca228019c57dad45040ea9ddf023f6ce')
    packet=p['decode'](pinned(directory/'packet.json',packet_pin))
    read=lambda name:p['decode']((directory/name).read_bytes())
    intent=read('intent.json')
    req=repair_request(packet,read('release.json'),intent['generation'])
    raw=pinned(directory/'source.tgz',packet['archive'])
    build=read('build.json')
    need(intent['packet']==packet_pin and intent['request']==req and build['id']==read('accepted.json')['id']
         and p['UUID'].fullmatch(build['id']) and build['id']!=JOB and build['status']=='SUCCESS'
         and build['projectId']=='bajuto-step05-synth'
         and all(build[k]==req[k] for k in ('source','serviceAccount','images','timeout','queueTtl')))
    time=lambda s:datetime.fromisoformat(s.replace('Z','+00:00'))
    need(time(intent['grantStart'])<=time(intent['dispatch'])<=time(build['createTime'])<=time(build['startTime'])
         <=time(build['finishTime'])<time(intent['grantExpiry']))
    images=build['results']['images']
    need(len(images)==len(set(i['digest'] for i in images))==2 and
         sorted(i['name'] for i in images)==sorted(req['images']))
    return verified_subjects(directory,p,key,prior,req,build,images,raw,packet['archive'],packet_pin,True,False)


def diagnostic(exc):
    import traceback
    return [type(exc).__name__,*[f'{Path(f.filename).name}:{f.name}:{f.lineno}'
            for f in traceback.extract_tb(exc.__traceback__)]]


JOB='14877bee-e02c-471c-bc20-db78a48c7405'
CLOSED='8a153357734d3cb15614f11d66c35373848e60d9fee4d695c27f4e195008fecc'


def retrospective(directory):
    closed=json.loads(pinned(directory/'closed.json',CLOSED))
    pinned(directory/'billing/unlinked',closed['unlink'])
    need(closed['buildVerified'] is False and closed['executionAllowed'] is False)
    result=children(directory,retrospective=True)
    need(result['job']==JOB and len(result['subjects'])==4)
    result.update(retrospective=True,closure=CLOSED,deploymentAllowed=False,
                  inputs={str(f.relative_to(directory)):sha(f.read_bytes())
                          for f in directory.rglob('*') if f.is_file()})
    return result


if __name__=='__main__':
    try:
        if sys.argv[1:2]==['route-repair']:
            import re
            path,pin=sys.argv[2:]
            need(re.fullmatch('[a-f0-9]{64}',pin))
            result=route_repair(Path(path),pin)
        else:
            action,path=sys.argv[1:]
            result={'base':base,'children':children,'retrospective':retrospective}[action](Path(path))
        result.update(key=KEY,tools=TOOLS,verifier=sha(Path(__file__).read_bytes()),executionAllowed=False)
        print(json.dumps(result,sort_keys=True,separators=(',',':')))
    except Exception as exc:
        if sys.argv[1:2]==['retrospective']:
            print(json.dumps(diagnostic(exc)),file=sys.stderr)
        sys.exit('HOLD provider evidence mismatch')
