#!/usr/bin/env python3
"""Collect the one approved final-base evidence packet. No signing or cloud writes."""

import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
import posixpath
from pathlib import Path
import pwd
import re
import shutil
import runpy
import stat
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = '9731857c-c455-4fd8-8cd6-f850bc0ae081'
ATTEMPT = '5e85291d27f349c6'
ACK = 'c4ffdc49d994d3282a699a1205090a939c3769dcb4caa1f2759aa38561707663'
PEM = 'd8a71d95c776028a1377ce6bb8bd5b0fbcc0e8c6c74ae1692557e4753b6df5d4'
CHILD = 'sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
REGISTRY = 'asia-south1-docker.pkg.dev'
IMAGE = REGISTRY + '/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base'
REFERENCE = IMAGE + '@' + CHILD
TAG = 'v2-base-79f6113dfb44-5e85291d27f349c6'
BUILDER = 'oldx-step04-build@oldx-staging.iam.gserviceaccount.com'
AGENT = 'service-38472235077@gcp-sa-cloudbuild.iam.gserviceaccount.com'
COLLECTION_APPROVAL = '7586962862'
LOCAL_PARENT = Path('/var/tmp')
MATERIALS = '922e31fe673356b2c5070d3fc38e2e2610be5b251873c8e0a0266ba8636f1836'
JOURNAL = Path('/root/.local/state/oldx-step05-v2-base-final-' + ATTEMPT)
BUNDLE_FILES = ('approval.json', 'exact-request.json', '001-AUTHORITY_ADMISSION.json',
                '002-BUILD_INTENT.json', '004-BUILD_ACCEPTED.json')
RECOVERY_BUNDLE = {
    'build.json': 'a1406947a79877d208cdec7d3da2656f2d3ff0e22940992910aecbeb42fa47f7',
    'tag.json': '34e5061beddd0eb012c270e7cc29a681cdcd6953fc51abf1b03542a1a3a193b0',
    'manifest.json': CHILD.removeprefix('sha256:'),
    'provenance.json': 'f79e5856cc06ba6651acc8d3b6f095ed637a3b7c7727ec9be15c84c1a655165c',
}
RECOVERY_NAME = 'local-digest-custody-recovery-7588355841'

LIMIT = 32 * 1024 * 1024
METHODS = {
    'token': ('GenerateAccessToken',),
    'occurrence': ('grafeas.v1.Grafeas.CreateOccurrence', 'grafeas.v1.Grafeas.BatchCreateOccurrences',
                   'grafeas.v1beta1.GrafeasV1Beta1.CreateOccurrence',
                   'google.devtools.containeranalysis.v1alpha1.ContainerAnalysis.CreateOccurrence'),
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(path, digest):
    file = ROOT / path
    raw = file.read_bytes()
    require(sha(raw) == digest, 'SOURCE_PIN')
    return runpy.run_path(str(file))


def safe_path(name):
    path = name.removeprefix('./').lstrip('/')
    require(path and path == posixpath.normpath(path) and '..' not in path.split('/'), 'FILE_PATH')
    return path


def inventory(archive, *, selected=None):
    files = {}
    for member in archive:
        if member.isdir():
            continue
        name = safe_path(member.name)
        if selected is not None and not selected(name):
            continue
        require(name not in files, 'DUPLICATE_FILE')
        if member.issym():
            files[name] = ('symlink', member.linkname)
        elif member.isreg():
            with archive.extractfile(member) as file:
                files[name] = ('sha256', hashlib.file_digest(file, 'sha256').hexdigest())
        elif member.islnk() and selected is None:
            files[name] = ('hardlink', safe_path(member.linkname))
        else:
            raise ValueError('UNSUPPORTED_FILE_TYPE')
    for name, (kind, target) in tuple(files.items()):
        if kind == 'hardlink':
            require(target in files and files[target][0] == 'sha256', 'HARDLINK_TARGET')
            files[name] = files[target]
    return files


def reconcile(files, packages, sbom):
    require(set(files) == set(packages), 'RUNTIME_FILE_SET')
    digests = {}
    for row in sbom['files']:
        hashes = {entry['value'] for entry in row.get('digests', []) if entry['algorithm'] == 'sha256'}
        if hashes:
            path = safe_path(row['location']['path'])
            require(len(hashes) == 1 and path not in digests, 'SBOM_FILE_AMBIGUOUS')
            digests[path] = hashes.pop()
    require(set(digests) <= set(files), 'SBOM_EXTRA_CONTENT')
    for name, (kind, value) in files.items():
        owner, expected = packages[name]
        require(expected == (kind, value), 'RUNTIME_FILE_BYTES_OR_LINK')
        if kind == 'sha256':
            require(digests.get(name) == value, 'SBOM_FILE_DIGEST')
    return [{'path': '/' + name, 'source': packages[name][0], 'kind': kind, 'value': value}
            for name, (kind, value) in sorted(files.items())]


def audit_filter(kind, start, finish):
    service = 'iamcredentials.googleapis.com' if kind == 'token' else 'containeranalysis.googleapis.com'
    permission = 'iam.serviceAccounts.getAccessToken' if kind == 'token' else 'containeranalysis.occurrences.create'
    methods = ' OR '.join(f'protoPayload.methodName="{method}"' for method in METHODS[kind])
    # Scope the export to the exact builder or immutable child. Attribution still needs exact build correlation.
    def matches(paths, values):
        return ' OR '.join(f'{path}="{value}"' for path in paths for value in values)
    if kind == 'token':
        scope = matches(('protoPayload.resourceName', 'protoPayload.request.name'),
                        (f'projects/-/serviceAccounts/{BUILDER}', f'projects/oldx-staging/serviceAccounts/{BUILDER}'))
    else:
        scope = matches(('protoPayload.request.occurrence.resourceUri', 'protoPayload.response.resourceUri',
                         'protoPayload.request.occurrences.resourceUri', 'protoPayload.response.occurrences.resourceUri'),
                        (REFERENCE, 'https://' + REFERENCE))
    return (f'log_id("cloudaudit.googleapis.com/data_access") AND timestamp>="{start}" AND timestamp<="{finish}"'
            f' AND protoPayload.serviceName="{service}" AND ({methods})'
            f' AND protoPayload.authenticationInfo.principalEmail="{AGENT}"'
            f' AND protoPayload.authorizationInfo.permission="{permission}" AND ({scope})')


def exact_values(value):
    if isinstance(value, dict):
        for field in value.values():
            yield from exact_values(field)
    elif isinstance(value, list):
        for item in value:
            yield from exact_values(item)
    elif isinstance(value, str):
        yield value


def attributable(kind, row, start, finish):
    payload=row.get('protoPayload',{})
    status=payload.get('status') or {}
    permission='iam.serviceAccounts.getAccessToken' if kind=='token' else 'containeranalysis.occurrences.create'
    service='iamcredentials.googleapis.com' if kind=='token' else 'containeranalysis.googleapis.com'
    actor=payload.get('authenticationInfo',{}).get('principalEmail')
    stamp=utc(row.get('timestamp',''))
    require(utc(start)<=stamp<=utc(finish) and row.get('insertId'),'AUDIT_EVENT_OUTSIDE_SCOPE')
    if (actor!=AGENT or payload.get('serviceName')!=service or payload.get('methodName') not in METHODS[kind]
            or status.get('code',0)!=0 or not any(
                item.get('permission')==permission and item.get('granted') is True
                for item in payload.get('authorizationInfo',[]))):
        return False
    request,response=payload.get('request',{}),payload.get('response',{})
    values=set(exact_values([request,response,payload.get('resourceName')]))
    if kind=='token':
        target={f'projects/-/serviceAccounts/{BUILDER}',f'projects/oldx-staging/serviceAccounts/{BUILDER}'}
    else:
        target={REFERENCE,'https://'+REFERENCE}
    if not values & target:
        return False
    # Timestamp proximity alone cannot link an action to a build.
    correlation=set(exact_values([payload.get('metadata'),row.get('operation'),row.get('labels')]))
    build_names={BUILD,*{f'projects/{project}/locations/asia-south1/builds/{BUILD}'
                         for project in ('oldx-staging','38472235077')}}
    return bool(correlation & build_names)



def utc(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(result.utcoffset() is not None and not result.utcoffset().total_seconds(), 'BUILD_TIMESTAMP')
    return result


TLS = r"""
import assert from 'node:assert/strict';
import tls from 'node:tls';
import {readFileSync} from 'node:fs';
assert.equal(process.getuid(),65532);
assert.equal(process.getgid(),65532);
const positive = process.argv[2] === 'positive';
let server;
if (!positive) {
  server = tls.createServer({key:readFileSync('/fixture-key.pem'),cert:readFileSync('/fixture-cert.pem')});
  await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
}
const outcome = await new Promise((resolve,reject) => {
  const socket=tls.connect(positive?
    {host:'deb.debian.org',port:443,servername:'deb.debian.org',rejectUnauthorized:true}:
    {host:'127.0.0.1',port:server.address().port,servername:'localhost',rejectUnauthorized:true});
  socket.setTimeout(8000,()=>socket.destroy(new Error('TLS_TIMEOUT')));
  socket.once('error',reject);
  socket.once('secureConnect',()=>{resolve(socket.authorized);socket.destroy();});
}).catch(error=>error.code);
server?.close();
assert.equal(outcome,positive?true:'DEPTH_ZERO_SELF_SIGNED_CERT');
process.stdout.write(positive?'POSITIVE_CHAIN_HOSTNAME_PASS':'NEGATIVE_UNTRUSTED_CHAIN_PASS');
"""


def local_image_identity(images,reference,manifest_raw,decode):
    manifest=decode(manifest_raw)
    child='sha256:'+sha(manifest_raw)
    config=manifest['config']['digest']
    require(reference.endswith('@'+child) and re.fullmatch(r'sha256:[a-f0-9]{64}',config),
            'LOCAL_DIGEST_MANIFEST_BINDING')
    require(isinstance(images,list) and len(images)==1,'LOCAL_DIGEST_CUSTODY')
    image=images[0]
    require(image.get('Id') in (config,child)
            and isinstance(image.get('RepoDigests'),list) and reference in image['RepoDigests']
            and (image.get('Os'),image.get('Architecture'))==('linux','amd64'),'LOCAL_DIGEST_CUSTODY')
    descriptor=image.get('Descriptor')
    if image['Id']==child or descriptor is not None:
        require(isinstance(descriptor,dict) and descriptor.get('digest')==child
                and descriptor.get('mediaType')==manifest['mediaType']
                and type(descriptor.get('size')) is int and descriptor['size']==len(manifest_raw),
                'LOCAL_MANIFEST_DESCRIPTOR')
    return 'MANIFEST_ID' if image['Id']==child else 'CONFIG_ID'


def read_recovery_bundle(fd,uid):
    required={*BUNDLE_FILES,'owner-verifier.pem',*RECOVERY_BUNDLE}
    require(set(os.listdir(fd))==required,'RECOVERY_CHECKPOINT_FILE_SET')
    retained={}
    for name in sorted(required):
        entry=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=fd)
        with os.fdopen(entry,'rb') as file:
            info=os.fstat(file.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid==uid
                    and stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=4*1024*1024,
                    'RECOVERY_PRIVATE_FILE')
            data=file.read(info.st_size+1)
            require(len(data)==info.st_size,'RECOVERY_PRIVATE_FILE_CHANGED')
        if name in RECOVERY_BUNDLE:
            require(sha(data)==RECOVERY_BUNDLE[name],'RECOVERY_RETAINED_PIN')
        retained[name]=data
    return retained



def audit(build,summary,decode,evidence,put,sdk,sdk_env):
    start, finish = (utc(build[field]).isoformat() for field in ('createTime','finishTime'))
    elapsed = (utc(finish) - utc(start)).total_seconds()
    require(0 < elapsed <= 11400, 'BOUNDED_AUDIT_WINDOW')
    for kind in METHODS:
        try:
            raw = evidence(sdk + ['logging','read',audit_filter(kind,start,finish),'--limit=11','--format=json'],
                           sdk_env, kind + '-audit.json', 60)
            rows = decode(raw)
            require(isinstance(rows, list) and len(rows) <= 10, 'AUDIT_LIMIT_OR_FORMAT')
            matches=[row for row in rows if attributable(kind,row,start,finish)]
            summary['audit'][kind]={'rows':len(rows),'sha256':sha(raw),'matchingBuildEvents':len(matches),
                                   'disposition':'ATTRIBUTED_PENDING_AI_REVIEW' if matches
                                   else 'HOLD_EXACT_BUILD_CORRELATION_UNVERIFIED'}
            if matches:
                token=kind=='token'
                summary['audit'][kind]['reviewEvents']=[
                    {'eventIdSha256':sha(row['insertId'].encode()),'timestamp':utc(row['timestamp']).isoformat(),
                     'method':row['protoPayload']['methodName'],'actor':AGENT,
                     'buildId':BUILD,'child':REFERENCE} for row in matches]
                put(kind+'-attribution.json',{
                    'buildId':BUILD,'child':REFERENCE,'actor':AGENT,
                    'target':build['serviceAccount'] if token else 'projects/oldx-staging',
                    'permission':'iam.serviceAccounts.getAccessToken' if token else 'containeranalysis.occurrences.create',
                    'disposition':'ATTRIBUTED_SUCCESS','auditEvidenceSha256':sha(raw),
                })
        except Exception:
            summary['audit'][kind] = {'disposition':'HOLD_READ_UNAVAILABLE_OR_BOUND_EXCEEDED'}


def collect(args, summary, resources):
    verifier = pinned('scripts/step05-v2-verify-built-base.py',
                      'f84f76ba5d927043958d41ba569e3330e9e4b2d62b25b2bf066c980f59f5c268')
    helper = pinned('scripts/step05-a3v-post-build.py', verifier['SCANNER_CUSTODY_PIN'])
    policy = pinned('scripts/step05-a3v-managed-provenance.py', verifier['REUSE_PIN'])
    launcher = pinned('scripts/step05-v2-base-final-once.py', verifier['BUILD_LAUNCHER_PIN'])
    base, _, _, _, _, _, closure, request, wanted = launcher['exact_request']()
    require(os.geteuid() == 0 and args.user != 'root', 'OWNER_ROOT_HANDOFF_REQUIRED')
    user = pwd.getpwnam(args.user)
    require(user.pw_uid != 0, 'EXISTING_NONROOT_REQUIRED')
    script_home = Path(user.pw_dir).resolve(strict=True)
    require(script_home.stat().st_uid == user.pw_uid, 'NONROOT_HOME_OWNERSHIP')
    ownerward = ['/usr/sbin/runuser', '-u', user.pw_name, '--']
    decode, save = policy['decode'], helper['save']
    read = lambda path, cap: policy['bounded_read'](path, cap, private=True)
    existing=LOCAL_PARENT/('oldx-final-base-verification-'+ATTEMPT)
    retained=None
    if args.resume_local_digest_custody:
        require(args.pem is None,'RECOVERY_USE_RETAINED_PEM')
        retained_fd=os.open(existing,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        resources.callback(os.close,retained_fd)
        info=os.fstat(retained_fd)
        require(info.st_uid==user.pw_uid and stat.S_IMODE(info.st_mode)==0o700,'RECOVERY_PRIVATE_DIRECTORY')
        retained=read_recovery_bundle(retained_fd,user.pw_uid)
    else:
        require(args.pem is not None,'APPROVED_PUBLIC_PEM_PATH')
    private={name:(read(JOURNAL/name,65536) if retained is None else retained[name])
             for name in BUNDLE_FILES}
    ack = decode(private['004-BUILD_ACCEPTED.json'])
    require(sha(private['004-BUILD_ACCEPTED.json']) == ACK and ack['buildId'] == BUILD
            and ack['requestSha256'] == launcher['REQUEST_SHA'] and private['exact-request.json'] == wanted,
            'EXACT_BUILD_JOURNAL')
    intent=decode(private['002-BUILD_INTENT.json'])
    authority=decode(private['001-AUTHORITY_ADMISSION.json'])
    bindings={'attempt':ATTEMPT,'packetSha256':base['PACKET'],'mechanismSha256':verifier['BUILD_LAUNCHER_PIN'],
              'requestSha256':launcher['REQUEST_SHA'],'approvalSha256':sha(private['approval.json'])}
    require(all(all(record.get(field)==value for field,value in bindings.items())
                for record in (ack,intent,authority))
            and (ack.get('event'),intent.get('event'),authority.get('event'))
                == ('BUILD_ACCEPTED','BUILD_INTENT','AUTHORITY_ADMISSION'),'JOURNAL_HANDOFF_BINDINGS')
    deferred=[row['expectedTuple'] for row in authority['decisions']
              if row['disposition']=='DEFERRED_PAB_UNKNOWN_INFO']
    require(deferred==[
        {'principal':AGENT,'permission':'iam.serviceAccounts.getAccessToken',
         'fullResourceName':'//iam.googleapis.com/projects/oldx-staging/serviceAccounts/'+BUILDER},
        {'principal':AGENT,'permission':'containeranalysis.occurrences.create',
         'fullResourceName':'//cloudresourcemanager.googleapis.com/projects/oldx-staging'},
    ],'EXACT_DEFERRED_PAB_SCOPE')
    pem=policy['bounded_read'](args.pem,16384) if retained is None else retained['owner-verifier.pem']
    require(sha(pem) == PEM and pem.startswith(b'-----BEGIN PUBLIC KEY-----\n'), 'APPROVED_PUBLIC_PEM')
    summary['phase'] = 'TOOLS'
    for path in (helper['SDK'], helper['CONFIG'], helper['SYFT'], helper['GRYPE']):
        require(helper['protected'](path), 'OWNER_TOOL_PATH')
    require(helper['CONFIG'].is_dir() and not helper['CONFIG'].stat().st_mode & 0o077,'PRIVATE_SDK_CONFIG')
    syft = helper['pinned'](helper['SYFT'], verifier['SYFT_SHA'], 128 * 1024 * 1024)
    grype = helper['pinned'](helper['GRYPE'], verifier['GRYPE_SHA'], 128 * 1024 * 1024)
    sdk_env, _ = helper['environment'](helper['CONFIG'])
    scanner_env={'HOME':str(script_home),'PATH':'/usr/bin:/bin','LC_ALL':'C',
                 'SYFT_CHECK_FOR_APP_UPDATE':'false','SYFT_FILE_METADATA_SELECTION':'all',
                 'SYFT_FILE_METADATA_DIGESTS':'sha256','GRYPE_CHECK_FOR_APP_UPDATE':'false',
                 'GRYPE_DB_AUTO_UPDATE':'false'}
    sdk = [str(helper['SDK']), '--quiet', '--account=' + helper['OWNER'], '--project=oldx-staging']
    parent = LOCAL_PARENT
    parent_info = parent.lstat()
    require(parent.resolve(strict=True) == parent and parent_info.st_uid == 0
            and stat.S_ISDIR(parent_info.st_mode) and parent_info.st_mode & stat.S_ISVTX,'EVIDENCE_PARENT')
    docker_config=resources.enter_context(tempfile.TemporaryDirectory(prefix='oldx-docker-local-',dir=parent))
    docker=['/usr/bin/docker','--host=unix:///var/run/docker.sock']
    docker_env={'HOME':'/root','PATH':'/usr/bin:/bin','LC_ALL':'C','DOCKER_CONFIG':docker_config}
    capture=helper['capture']
    require(capture(docker+['version','--format','{{.Server.Os}}/{{.Server.Arch}}'],docker_env,12).strip()
            == b'linux/amd64','OWNER_ROOT_DOCKER_PLATFORM')
    summary['docker']='OWNER_ROOT_LINUX_AMD64'
    summary['phase']='NONROOT_SCANNER_PREFLIGHT'
    scratch=Path(resources.enter_context(tempfile.TemporaryDirectory(prefix='oldx-pinned-scan-',dir=parent)))
    for name,data in (('syft',syft),('grype',grype)):
        tool=scratch/name
        with tool.open('xb') as file:
            file.write(data)
            os.fchown(file.fileno(),0,user.pw_gid)
            os.fchmod(file.fileno(),0o550)
    os.chown(scratch,0,user.pw_gid)
    scratch.chmod(0o710)
    for tool in ('syft','grype'):
        capture(ownerward+[str(scratch/tool),'version'],scanner_env,15)
    db=decode(capture(ownerward+[str(scratch/'grype'),'db','status','-o','json'],scanner_env,30))
    now=datetime.now(timezone.utc)
    built,schema=helper['db_metadata'](db,now)
    require(db['valid'] is True and (now-built).total_seconds()<=172800,'GRYPE_DB_HOLD')
    summary['scannerPreflight']={'syft':'1.57.1','grype':'0.122.1','dbBuilt':built.isoformat(),'dbSchema':schema}
    # Do not consume the collection marker on a local preflight failure.
    if retained is None:
        work=existing
        work.mkdir(mode=0o700)
        destination=work
    else:
        os.mkdir(RECOVERY_NAME,mode=0o700,dir_fd=retained_fd)
        recovery_fd=os.open(RECOVERY_NAME,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=retained_fd)
        resources.callback(os.close,recovery_fd)
        require(os.fstat(recovery_fd).st_uid==0,'RECOVERY_OUTPUT_OWNER')
        work=Path(f'/proc/{os.getpid()}/fd/{recovery_fd}')
        destination=existing/RECOVERY_NAME
    summary['phase']='BUILD_AND_PROVENANCE'

    def put(name, value):
        raw=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True)+'\n').encode()
        if retained is None:
            save(work/name,raw)
        else:
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=recovery_fd)
            with os.fdopen(fd,'wb') as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            os.fsync(recovery_fd)

    def evidence(command, env, name, timeout):
        return helper['evidence_call'](command, env, work / name, timeout)

    try:
        for name, raw in private.items():
            put(name, raw)
        put('owner-verifier.pem', pem)
        if retained is None:
            build_raw=evidence(sdk+['builds','describe',BUILD,'--region=asia-south1','--format=json'],
                               sdk_env,'build.json',60)
            token=capture(sdk+['auth','print-access-token'],sdk_env,45).strip().decode('ascii')
            require(re.fullmatch(r'[A-Za-z0-9._~+/-]{20,8192}={0,2}',token),'OWNER_AUTH')
            api=helper['HTTP'](token)
            relative='/locations/asia-south1/repositories/oldx-staging-images/packages/oldx-step05-v2-custom-base'
            status,tag_raw=api.get('artifactregistry.googleapis.com','/v1/projects/oldx-staging'+relative+'/tags/'+TAG)
            require(status==200,'IMMUTABLE_TAG_UNAVAILABLE')
            put('tag.json',tag_raw)
            path='/v2/'+IMAGE.split('/',1)[1]+'/manifests/'+CHILD
            status,manifest=api.get(REGISTRY,path,accept=helper['ACCEPT'])
            require(status==200,'REGISTRY_MANIFEST_UNAVAILABLE')
            put('manifest.json',manifest)
            provenance=evidence(sdk+['artifacts','docker','images','describe',REFERENCE,'--show-provenance','--format=json'],
                                sdk_env,'provenance.json',90)
        else:
            for name in RECOVERY_BUNDLE:
                put(name,retained[name])
            build_raw,tag_raw,manifest,provenance=(retained[name] for name in RECOVERY_BUNDLE)
        build=decode(build_raw)
        require(build['id']==BUILD and build['status']=='SUCCESS','EXACT_TERMINAL_BUILD')
        tag=decode(tag_raw)
        relative='/locations/asia-south1/repositories/oldx-staging-images/packages/oldx-step05-v2-custom-base'
        names={'projects/'+project+relative for project in ('oldx-staging','38472235077')}
        require(any(tag['name']==name+'/tags/'+TAG and tag['version']==name+'/versions/'+CHILD for name in names),
                'IMMUTABLE_TAG_DIGEST')
        require('sha256:'+sha(manifest)==CHILD,'REGISTRY_MANIFEST_DIGEST')
        descriptor=decode(manifest)['config']
        require(re.fullmatch(r'sha256:[0-9a-f]{64}',descriptor['digest']),'CONFIG_DIGEST_SHAPE')
        statement=policy['authenticated_statement'](decode(provenance),
                    (ROOT/'deployment/four-role/a3v-google-hosted-worker-v1.pem').read_bytes())
        verifier['verify_build_provenance'](policy,statement,request,build,CHILD.removeprefix('sha256:'))
        if retained is None:
            with tempfile.TemporaryDirectory(prefix='oldx-digest-auth-',dir=parent) as temp:
                auth=Path(temp)
                credentials=base64.b64encode(('oauth2accesstoken:'+token).encode()).decode()
                save(auth/'config.json',json.dumps({'auths':{REGISTRY:{'auth':credentials}}}).encode())
                del token,api,credentials
                capture(docker+['pull','--platform=linux/amd64',REFERENCE],{**docker_env,'DOCKER_CONFIG':str(auth)},300)
        else:
            summary['recovery']='RETAINED_LOCAL_DIGEST_CUSTODY'
        images=decode(capture(docker+['image','inspect',REFERENCE],docker_env))
        summary['dockerIdentity']=local_image_identity(images,REFERENCE,manifest,decode)
        archive_path=work/'image.tar'
        with archive_path.open('xb') as archive:
            result=subprocess.run(docker+['image','save',REFERENCE],env=docker_env,
                       stdin=subprocess.DEVNULL,stdout=archive,stderr=subprocess.DEVNULL,timeout=300,
                       preexec_fn=helper['limit_archive'])
            require(result.returncode==0 and 0<archive.tell()<=helper['ARCHIVE_LIMIT'],'CONFIG_ARCHIVE')
        config,archive_sha=verifier['archive_custody'](archive_path,descriptor['digest'].removeprefix('sha256:'),decode)
        put('config.json',config)
        config_id=verifier['verify_image_config'](policy,manifest,config)
        labels = decode(config)['config']['Labels']
        materials = {Path(pin['Filename']).name:pin['SHA256'] for pin in closure['packages'].values()}
        materials[closure['node']['sourcePath']] = closure['node']['sha256']
        material_bytes = (json.dumps({'packetSha256':base['PACKET'],'materials':dict(sorted(materials.items()))},
                                    separators=(',',':'))+'\n').encode()
        require(sha(material_bytes)==MATERIALS==labels['org.oldx.step05.materials.sha256']
                and labels['org.oldx.step05.source.revision']==launcher['SOURCE'],'SIGNED_MATERIALS')
        put('materials.json',material_bytes)
        summary.update(provenance='PASS', materialsSha256=MATERIALS, configSha256=config_id,
                       buildSha256=sha((work/'build.json').read_bytes()), manifestSha256=sha(manifest),
                       provenanceSha256=sha(provenance), tagSha256=sha(tag_raw), terminalStatus='SUCCESS')
        summary['phase']='SCANS_AND_RUNTIME'
        try:
            run_local(user,ownerward,scanner_env,docker,docker_env,work,summary,helper,policy,verifier,
                      closure,config_id,put,scratch,db,(built,schema),archive_path,archive_sha)
        except Exception as error:
            summary['localHold']=reason(error)
        if 'localHold' not in summary:
            summary['phase']='BOUNDED_AUDIT'
            audit(build,summary,decode,evidence,put,sdk,sdk_env)
    finally:
        # Transfer only this dedicated bundle to the preexisting verifier. Leave the root journals untouched.
        for file in work.iterdir():
            if file.is_file() and not file.is_symlink():
                os.chown(file,user.pw_uid,user.pw_gid)
        if retained is None:
            os.chown(work,user.pw_uid,user.pw_gid)
        else:
            os.fchown(recovery_fd,user.pw_uid,user.pw_gid)
        print('PRIVATE_EVIDENCE_DIRECTORY='+str(destination))


def package_files(closure, files, helper, env, work, *, package_metadata=None, cached_packages=None):
    # No archive member is extracted to the host. Read only the reviewed runtime paths.
    from urllib.request import Request, build_opener
    opener = build_opener(helper_no_redirect())
    libdir = 'usr/lib/x86_64-linux-gnu/'
    wanted = {libdir + name for name in closure['runtimeLibraries']}
    result, anchors = {}, {}
    for name in closure['runtimePackages']:
        pin = closure['packages'][name]
        relative = pin['Filename']
        require(re.fullmatch(r'pool/[A-Za-z0-9/+_.~:-]+\.deb',relative)
                and '..' not in relative.split('/'),'PACKAGE_PATH')
        maximum = int(pin['Size'])
        require(0 < maximum <= 32*1024*1024,'PACKAGE_SIZE')
        repo = 'debian-security' if pin['index']=='security' else 'debian'
        request = Request('https://deb.debian.org/'+repo+'/'+relative)
        if cached_packages is not None:
            fd=os.open(cached_packages/Path(relative).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as package:
                require(stat.S_ISREG(os.fstat(package.fileno()).st_mode),'LOCKED_PACKAGE_CACHE_FILE')
                raw=package.read(maximum+1)
        else:
            with opener.open(request, timeout=12) as response:
                require(response.status==200,'LOCKED_PACKAGE_UNAVAILABLE')
                raw=response.read(maximum+1)
        require(len(raw)==maximum and sha(raw)==pin['SHA256'],'LOCKED_PACKAGE_BYTES')
        with tempfile.TemporaryDirectory(dir=work) as temp:
            deb=Path(temp)/'input.deb'
            deb.write_bytes(raw)
            with tempfile.TemporaryFile(dir=temp) as data:
                cmd=subprocess.run(['/usr/bin/dpkg-deb','--fsys-tarfile',str(deb)],env=env,check=False,
                                   stdout=data,stderr=subprocess.DEVNULL,timeout=25,
                                   preexec_fn=helper['limit_archive'])
                require(cmd.returncode==0,'DEB_ARCHIVE')
                data.seek(0)
                with tarfile.open(fileobj=data,mode='r:') as archive:
                    selected=inventory(archive,selected=lambda path:path in wanted)
                    if name=='ca-certificates':
                        for member in archive.getmembers():
                            path=member.name.removeprefix('./')
                            if member.isreg() and path.startswith('usr/share/ca-certificates/mozilla/') and path.endswith('.crt'):
                                with archive.extractfile(member) as source:
                                    anchors[path]=source.read().decode().strip()+'\n'
            if package_metadata is not None and (selected or name=='ca-certificates'):
                data=helper['capture'](['/usr/bin/dpkg-deb','--field',str(deb)],env,12).decode()
                fields=dict(line.split(': ',1) for line in data.splitlines() if ': ' in line
                            and not line.startswith((' ','\t')))
                require((fields.get('Package'),fields.get('Version'),fields.get('Architecture'))
                        ==(name,pin['Version'],pin['Architecture']),'DEBIAN_CONTROL_IDENTITY')
                source=re.fullmatch(r'([a-z0-9+.-]+)(?: \(([^()]+)\))?',
                                    fields.get('Source',name))
                require(source is not None,'DEBIAN_CONTROL_SOURCE')
                package_metadata[name]={'debSha256':pin['SHA256'],'version':pin['Version'],
                                        'architecture':pin['Architecture'],'source':source[1],
                                        'sourceVersion':source[2] or pin['Version']}
        require(not set(result)&set(selected),'AMBIGUOUS_RUNTIME_PACKAGE_OWNER')
        result.update({path:(name,value) for path,value in selected.items()})
    require(wanted==set(result) and anchors,'LOCKED_RUNTIME_MATERIALS')
    result['etc/ssl/certs/ca-certificates.crt']=('ca-certificates',
                          ('sha256',sha(''.join(anchors[key] for key in sorted(anchors)).encode())))
    for path, text in {
        'etc/passwd':'nonroot:x:65532:65532:Nonroot:/nonexistent:/sbin/nologin\n',
        'etc/group':'nonroot:x:65532:\n',
        'etc/nsswitch.conf':'passwd: files\ngroup: files\nhosts: files dns\n',
        'etc/ssl/openssl.cnf':('openssl_conf = openssl_init\n[openssl_init]\nproviders = providers\n'
                               '[providers]\ndefault = default_provider\n[default_provider]\nactivate = 1\n'),
    }.items():
        result[path]=('signed-assembly-recipe',('sha256',sha(text.encode())))
    for path,target in {'lib':'usr/lib','lib64':'usr/lib64',
                         'usr/lib64/ld-linux-x86-64.so.2':'../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'}.items():
        result[path]=('signed-assembly-recipe',('symlink',target))
    result['nodejs/bin/node']=('signed-Node-build',files['nodejs/bin/node'])
    return result


def helper_no_redirect():
    from urllib.request import HTTPRedirectHandler

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    return NoRedirect()


def run_local(user,ownerward,env,docker,docker_env,work,summary,helper,policy,verifier,closure,
              config_id,put,scratch,db,db_identity,archive_path,archive_sha):
    capture = helper['capture']
    decode = policy['decode']
    bound = docker+['run','--rm','-i','--pull=never','--read-only','--cap-drop=ALL',
                    '--user=65532:65532','--security-opt=no-new-privileges','--pids-limit=64','--memory=256m','--cpus=1']

    def run_image(options, source, argument):
        result = subprocess.run(bound+options+[REFERENCE,'--input-type=module','-',argument],env=docker_env,
                                input=source,capture_output=True,timeout=40,check=False)
        require(result.returncode==0 and len(result.stdout)<4096 and not result.stderr.strip(),
                'NONROOT_RUNTIME_OR_TLS_FAILED')
        return result.stdout.decode().strip()

    smoke = ROOT/'deployment/four-role/v2-custom-base-smoke.mjs'
    require(run_image(['--network=none'],smoke.read_bytes(),'v24.24.0')=='V2_BASE_RUNTIME Smoke PASS',
            'NONROOT_SMOKE')
    summary['runtimeSmoke']='PASS'
    with tempfile.TemporaryDirectory(prefix='oldx-runtime-') as temp:
        runner = Path(temp)
        fixture_key,fixture_cert = runner/'fixture-key.pem',runner/'fixture-cert.pem'
        fixture_env={'PATH':'/usr/bin:/bin','OPENSSL_CONF':'/etc/ssl/openssl.cnf','LC_ALL':'C'}
        capture(['/usr/bin/openssl','req','-new','-x509','-newkey','rsa:2048','-nodes','-days','1',
                 '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                 '-keyout',str(fixture_key),'-out',str(fixture_cert)],fixture_env,15)
        for path in (fixture_key,fixture_cert):
            path.chmod(0o444)
        positive = run_image(['--network=bridge'],TLS.encode(),'positive')
        negative = run_image(['--network=none',
                   '--mount',f'type=bind,src={fixture_key},dst=/fixture-key.pem,readonly',
                   '--mount',f'type=bind,src={fixture_cert},dst=/fixture-cert.pem,readonly'],
                   TLS.encode(),'negative')
        require(positive=='POSITIVE_CHAIN_HOSTNAME_PASS' and negative=='NEGATIVE_UNTRUSTED_CHAIN_PASS','TLS_PROBES')
        put('tls-positive-negative.json',{'child':REFERENCE,'positiveHost':'deb.debian.org:443',
                                         'positive':positive,'negative':negative,
                                         'negativeFixture':'isolated loopback self-signed test certificate'})
        summary['tls']='PASS'

    cid = capture(docker+['create','--pull=never','--network=none','--read-only','--user=65532:65532',REFERENCE],docker_env,30).decode().strip()
    require(re.fullmatch(r'[0-9a-f]{64}',cid),'EXACT_LOCAL_CONTAINER_ID')
    try:
        with tempfile.TemporaryFile(dir=work) as rootfs:
            result = subprocess.run(docker+['export',cid],env=docker_env,stdout=rootfs,stderr=subprocess.DEVNULL,
                                    timeout=120,preexec_fn=helper['limit_archive'],check=False)
            require(result.returncode==0 and 0<rootfs.tell()<=helper['ARCHIVE_LIMIT'],'ROOTFS_EXPORT')
            rootfs.seek(0)
            with tarfile.open(fileobj=rootfs,mode='r:') as archive:
                files = inventory(archive)
                member = next(item for item in archive.getmembers() if item.isreg() and safe_path(item.name)=='nodejs/bin/node')
                require(member.isreg() and 0<member.size<=256*1024*1024,'NODE_ELF_FILE')
                with archive.extractfile(member) as source, tempfile.NamedTemporaryFile(dir=work) as node:
                    shutil.copyfileobj(source,node)
                    node.flush()
                    elf=capture(['/usr/bin/readelf','-d',node.name],env,15).decode()
    finally:
        capture(docker+['container','rm',cid],docker_env,30)
    needed = re.findall(r'\(NEEDED\).*?\[([^]]+)\]',elf)
    require({'libssl.so.3','libcrypto.so.3','libzstd.so.1'}<=set(needed)
            and not re.search(r'\((?:RPATH|RUNPATH)\)',elf),'ELF_LINKAGE')
    put('runtime-linkage.json',{'child':REFERENCE,'configSha256':config_id,'uid':65532,'gid':65532,
                                'node':'v24.24.0','nonrootSmoke':True,'needed':needed,
                                'rpathOrRunpath':False,'nodeSha256':files['nodejs/bin/node'][1]})
    summary['elf']='PASS'

    put('grype-db.json',db)
    scan_archive=scratch/'image.tar'
    fd=os.open(scan_archive,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with archive_path.open('rb') as source, os.fdopen(fd,'wb') as target:
        shutil.copyfileobj(source,target)
        os.fchown(target.fileno(),0,user.pw_gid)
        os.fchmod(target.fileno(),0o440)
    with scan_archive.open('rb') as file:
        require(hashlib.file_digest(file,'sha256').hexdigest()==archive_sha,'SCANNER_ARCHIVE_TRANSFER')
    sbom=helper['evidence_call'](ownerward+[str(scratch/'syft'),'scan','--from','docker-archive',str(scan_archive),
                     '--scope','squashed','-o','syft-json'],env,work/'syft.json',600)
    require(len(sbom)<=LIMIT,'SBOM_SIZE')
    archive_record={'child':REFERENCE,'configSha256':config_id,'archiveSha256':archive_sha,
                    'sourcePath':str(scan_archive),'sbomSha256':sha(sbom)}
    scan_input=verifier['archive_scan_input'](policy,sbom,REFERENCE,config_id,archive_record,archive_sha)
    helper['verify_sbom'](sbom,scan_input,'sha256:'+config_id)
    put('scanner-archive.json',archive_record)
    local_sbom=scratch/'syft.json'
    fd=os.open(local_sbom,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,'wb') as destination:
        destination.write(sbom)
        os.fchown(destination.fileno(),0,user.pw_gid)
        os.fchmod(destination.fileno(),0o440)
    grype=helper['evidence_call'](ownerward+[str(scratch/'grype'),'sbom:'+str(local_sbom),'-o','json'],
                                env,work/'grype.json',600)
    require(len(grype)<=LIMIT and local_sbom.read_bytes()==sbom,'GRYPE_INPUT')
    scan=helper['scan_summary'](sbom,grype,scan_input,'sha256:'+config_id,db_identity)
    summary['scan']={**scan,'grypeInputSbomSha256':sha(sbom)}
    if any(scan['severity'].get(value,0) for value in ('High','Critical','Unknown')):
        findings=[]
        for match in decode(grype)['matches']:
            vuln=match['vulnerability']
            if vuln.get('severity') not in ('Medium','Low','Negligible'):
                item=match.get('artifact',{})
                findings.append({key:safe_label(value) for key,value in {
                    'id':vuln.get('id'),'severity':vuln.get('severity'),'package':item.get('name'),
                    'version':item.get('version')}.items()})
        summary['reviewFindings']=findings[:50]
        raise ValueError('SCAN_FINDINGS_REQUIRE_DISPOSITION')
    verifier['verify_scans'](policy,sbom,grype,REFERENCE,config_id,datetime.now(timezone.utc),
                             archive_record=archive_record,archive_sha=archive_sha)
    packages=package_files(closure,files,helper,env,work)
    sbom_data=decode(sbom)
    rows=reconcile(files,packages,sbom_data)
    mapped={row['source'] for row in rows if row['source'] in closure['runtimePackages']}
    seen={(item.get('name'), item.get('version')) for item in sbom_data['artifacts'] if item.get('type')=='deb'}
    missing=sorted(name for name in mapped if (name,closure['packages'][name]['Version']) not in seen)
    put('sbom-reconciliation.json',{'child':REFERENCE,'sbomSha256':sha(sbom),'files':rows,
                                   'uncatalogedRuntimePackages':missing,'fileDigestsMatched':True})
    summary['fileReconciliation']={'files':len(rows),'uncatalogedRuntimePackages':missing}
    require(not missing,'SBOM_PACKAGE_COVERAGE_HOLD')


def safe_label(value):
    return value if isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9._:+~/-]{1,120}',value) else None


def reason(error):
    label=str(error)
    return label if re.fullmatch(r'[A-Z][A-Z0-9_]{0,79}',label) else type(error).__name__


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--user',required=True,help='Existing approved nonroot Ubuntu account')
    parser.add_argument('--pem',type=Path,help='Approved public PEM for a new collection only')
    parser.add_argument('--resume-local-digest-custody',action='store_true',
                        help='Use only the exact retained 7588355841 checkpoint and existing downloaded image')
    args=parser.parse_args()
    os.umask(0o077)
    summary={'approvalComment':COLLECTION_APPROVAL,'buildId':BUILD,'child':REFERENCE,'ackSha256':ACK,
             'publicPemSha256':PEM,'audit':{},'phase':'LOCAL_BINDINGS','result':'HOLD',
             'receiptSigned':False,'productEnabled':False,'productionEnabled':False}
    try:
        with ExitStack() as resources:
            collect(args,summary,resources)
        if 'localHold' not in summary and all(summary['audit'].get(kind,{}).get('disposition')=='ATTRIBUTED_PENDING_AI_REVIEW'
                                              for kind in METHODS):
            summary['result']='COLLECTED_PENDING_CHATGPT_REVIEW'
    except Exception as error:
        summary['reason']=reason(error)
    print(json.dumps(summary,sort_keys=True))
    return 0 if summary['result'].startswith('COLLECTED') else 1


if __name__=='__main__':
    raise SystemExit(main())
