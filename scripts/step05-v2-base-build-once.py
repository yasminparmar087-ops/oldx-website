#!/usr/bin/env python3
"""Owner-side exact single base Build submission. No deployment or scan path."""
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import sys

APPROVAL='--owner-approved-step05-v2-base-build-once'
STATE=Path('/root/.local/state')
ASSETS=Path(__file__).resolve().parents[1]/'deployment/four-role'
PACKET='adb09b5ed97f5b30eab0fc7693c532cb44abcadcbd3f4b1060ae275c1c0f56da'
STAGE='3ef00fdd9bc32b279e8877e6d786f2c57bf50c026577ec74da56af0a8e2c04c6'
SMOKE='f41a7544fba32b5e77e834b81875f4a35405b56e80be7a6f7345d978ce8f2eac'
SCAFFOLD_PIN='b057a3494eb49ffbc070aa9057ed0ad4a9ee4adbd992b564420e3ad4752b5b42'
CHECKPOINT='9d10e2e93f21c5758d8452a9bded1a6c24b5891d'
SOURCE_BRANCH='step05-v2-base-path-recovery'
GIT_URL='https://github.com/yasminparmar087-ops/oldx-website'
GIT_API='/repos/yasminparmar087-ops/oldx-website'
REGION_PATH='/v1/projects/oldx-staging/locations/asia-south1'
REPO=REGION_PATH+'/repositories/oldx-staging-images'
BUILD_PATH=REGION_PATH+'/builds?projectId=oldx-staging'
ADVISORY='/en/blog/vulnerability/december-2026-security-releases'
DEBIAN_SECURITY='/debian-security/dists/trixie-security/InRelease'
MINIMUM_DAY='2026-12-09'
ARCHIVE=re.compile(r'node-v(24)\.(\d+)\.(\d+)\.tar\.xz')


def require(ok,label):
    if not ok:
        raise ValueError(label)


def load():
    import hashlib
    import runpy
    path=Path(__file__).with_name('step05-v2-scaffold-once.py')
    require(hashlib.sha256(path.read_bytes()).hexdigest()==SCAFFOLD_PIN,'COMMON_PIN')
    common=runpy.run_path(str(path))
    collision=common['pinned']('step05-v2-collision-preflight',common['COLLISION_PIN'])
    a3v=common['pinned']('step05-a3v-managed-stage1-once',common['A3V_PIN'])
    _,preflight,helper,files=collision['load']()
    return common,a3v,preflight,helper,files


def artifacts(common,decode):
    root=ASSETS.parents[1]
    raw=(ASSETS/'v2-custom-base-build-proposal.json').read_bytes()
    require(common['sha'](raw)==PACKET,'PACKET_PIN')
    packet=decode(raw)
    require(all(packet[key] is False for key in ('executionAllowed','ownerBuildApproved','productEnabled','productionEnabled')),
            'PACKET_SCOPE')
    for path,expected in packet['inputs'].items():
        require(common['sha']((root/path).read_bytes())==expected,'PACKAGED_SOURCE')
    for path,pin in [('v2-custom-base-stage-inputs.mjs',STAGE),('v2-custom-base-smoke.mjs',SMOKE)]:
        require(common['sha']((ASSETS/path).read_bytes())==pin,'WORKER_SCRIPT_PIN')
    return packet,decode((ASSETS/'v2-custom-base-closure.json').read_bytes())


def approval(pin,common,helper,files):
    raw=files['read'](STATE/'oldx-step05-v2-base-only-approval.json',16384)
    require(common['sha'](raw)==pin,'APPROVAL_PIN')
    value=helper['decode'](raw)
    require(set(value)=={'schema','checkpoint','owner','packetSha256','recipeSha256','acknowledgedCost',
                         'officialAdvisorySha256','signedSourceClosureVerified','sourceRevision','attempt',
                         'approvedAt','expiresAt'}
            and value['schema']=='bajuto.step05.v2.base.approval.v1' and value['checkpoint']==CHECKPOINT
            and value['owner']==common['OWNER'] and value['packetSha256']==PACKET
            and value['acknowledgedCost'] is True and value['signedSourceClosureVerified'] is True
            and re.fullmatch(r'[a-f0-9]{40}',value['sourceRevision']) and re.fullmatch(r'[a-f0-9]{16}',value['attempt'])
            and all(re.fullmatch(r'[a-f0-9]{64}',value[key]) for key in ('recipeSha256','officialAdvisorySha256')),
            'APPROVAL_SCOPE')
    common['fresh'](value)
    return value


def node_security(common,api,closure,approved):
    archive=ARCHIVE.fullmatch(closure['node']['sourcePath'])
    require(archive is not None,'NODE_SOURCE_VERSION')
    version=tuple(map(int,archive.groups()))
    # December's announced fix must be incorporated in a newer reviewed lock.
    require(common['now']().date().isoformat()>=MINIMUM_DAY and version>(24,23,0),'NODE_DECEMBER_SECURITY_HOLD')
    status,document=api.raw('GET','nodejs.org',ADVISORY,auth=False,accept='text/html',cap=2*1024*1024)
    expected='v'+'.'.join(map(str,version))
    pins=closure['nodeSecurity']
    require(status==200 and common['sha'](document)==approved['officialAdvisorySha256']
            ==pins['officialAdvisorySha256'],'OFFICIAL_FIXED_RELEASE_NOT_BOUND')
    status,release=api.raw('GET','nodejs.org','/en/blog/release/'+expected,
                           auth=False,accept='text/html',cap=2*1024*1024)
    require(status==200 and common['sha'](release)==pins['officialReleasePostSha256'],'OFFICIAL_RELEASE_POST')
    status,index=api.raw('GET','nodejs.org','/dist/index.json',auth=False,cap=4*1024*1024)
    require(status==200,'OFFICIAL_RELEASE_INDEX')
    intake=runpy.run_path(str(Path(__file__).with_name('step05-v2-node-refresh-candidate.py')))
    current,published,indexed=intake['latest'](json.loads(index),document,release,common['now']().date())
    require(current==expected and published.isoformat()==pins['published']
            and indexed.isoformat()==pins['indexDate'],'NODE_LOCK_NOT_CURRENT')
    return expected


def debian_security(common,api):
    lock=json.loads((ASSETS/'v2-custom-base-inputs.json').read_bytes())['debian']
    require(common['now']()<common['instant'](lock['validUntil']),'DEBIAN_SECURITY_INDEX_EXPIRED')
    status,document=api.raw('GET','deb.debian.org',DEBIAN_SECURITY,
                            auth=False,accept='application/octet-stream',cap=512*1024)
    require(status==200 and common['sha'](document)==lock['inReleaseSha256'],'DEBIAN_SECURITY_INDEX_CHANGED')


def policy_tuple_matches(expected, observed):
    if not isinstance(observed, dict):
        return False
    if set(observed) - (set(expected) | {'permissionFqdn', 'conditionContext'}):
        return False
    if any(observed.get(key) != value for key, value in expected.items()):
        return False
    # v3beta can echo an empty context and the output-only IAM v2 permission.
    service, permission = expected['permission'].split('.', 1)
    fqdn = f'{service}.googleapis.com/{permission}'
    return observed.get('conditionContext', {}) == {} and observed.get('permissionFqdn', fqdn) == fqdn


def recipe(packet,approved):
    b=packet['build']
    source=approved['sourceRevision']
    output=b['repository']+'/'+b['imageName']+':v2-base-'+source[:12]+'-'+approved['attempt']
    archive=ARCHIVE.fullmatch(approved['nodeSource'])
    require(archive is not None,'NODE_SOURCE_VERSION')
    version='v'+'.'.join(archive.groups())
    staging='/v2-base/context'
    preamble='#!/bin/bash\nset -euo pipefail\ncd /workspace\n'
    stage_script=preamble+f'node deployment/four-role/v2-custom-base-stage-inputs.mjs {staging} {PACKET} {STAGE}\n'
    argv=[arg if arg!='<exact approved tag>' else output for arg in b['buildArgv']]
    dockerfile=f'{staging}/Dockerfile'
    require(argv[-1]==staging and argv[argv.index('-f')+1]==dockerfile, 'BUILD_CONTEXT_PIN')
    staged={
        'Dockerfile': 'Dockerfile.v2-custom-base',
        'v2-custom-base-assemble.mjs': 'v2-custom-base-assemble.mjs',
        'v2-custom-base-closure.json': 'v2-custom-base-closure.json',
    }
    context_checks=f'test -d {staging}/inputs\ntest -s {staging}/materials.json\n'
    for name, source_name in staged.items():
        file=f'{staging}/{name}'
        pin=packet['inputs']['deployment/four-role/'+source_name]
        context_checks+=f"test -f {file}\ntest -r {file}\n"
        context_checks+=f"printf '%s  %s\\n' {pin} {file} | sha256sum -c -\n"
    build_script=preamble+(
        context_checks+
        f"printf '%s  %s\\n' {SMOKE} deployment/four-role/v2-custom-base-smoke.mjs | sha256sum -c -\n"
        "export DOCKER_BUILDKIT=1\n"
        f'materials_sha=$(sha256sum {staging}/materials.json | cut -d" " -f1)\n'
        '[[ "$materials_sha" =~ ^[a-f0-9]{64}$ ]]\n'
        f'{shlex.join(argv[:-1])} --label "org.oldx.step05.materials.sha256=$materials_sha" '
        f'--label org.oldx.step05.source.revision={source} {argv[-1]}\n'
        f"image_id=$(docker image inspect --format '{{{{.Id}}}}' {shlex.quote(output)})\n"
        '[[ "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
        f'docker run --rm -i --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges '
        f'--pids-limit=64 --memory=256m --cpus=1 "$image_id" --input-type=module - {version} '
        '< deployment/four-role/v2-custom-base-smoke.mjs\n')
    return {'source':{'gitSource':{'url':GIT_URL,'revision':source}},
            'steps':[{'id':'v2-acquire-pinned-base-inputs','name':b['bootstrapImage'],'script':stage_script,'timeout':'540s'},
                     {'id':'v2-offline-base-and-smoke','name':b['workerImage'],'script':build_script,'timeout':'4740s'}],
            'images':[output],'serviceAccount':'projects/oldx-staging/serviceAccounts/'+b['serviceAccount'],
            'options':{'machineType':b['machineType'],'diskSizeGb':str(b['diskSizeGb']),
                       'logging':b['logging'],'requestedVerifyOption':b['requestedVerifyOption'],
                       'volumes':[{'name':'v2-base-proof','path':'/v2-base'}]},
            'timeout':str(b['timeoutSeconds'])+'s','queueTtl':str(b['queueTtlSeconds'])+'s',
            'tags':['oldx-step05-v2-base-only']}


def preflight(a3v,transport,scoped,request):
    status,value=transport.json('GET','api.github.com',GIT_API+'/branches/'+SOURCE_BRANCH,auth=False)
    require(status==200 and value.get('commit',{}).get('sha')==request['source']['gitSource']['revision'],
            'GIT_BRANCH_CHANGED')
    status,value=transport.json('GET','artifactregistry.googleapis.com',REPO)
    require(status==200 and value.get('name') in {REPO[4:],REPO[4:].replace('oldx-staging','38472235077',1)}
            and value.get('dockerConfig',{}).get('immutableTags') is True,'IMMUTABLE_TAGS_REQUIRED')
    tag=request['images'][0].rsplit(':',1)[1]
    path=REPO+'/packages/oldx-step05-v2-custom-base/tags/'+tag

    class PolicyQuotaAdapter:
        def json(self,method,host,path,body=None,**kwargs):
            if host!='policytroubleshooter.googleapis.com':
                return transport.json(method,host,path,body,**kwargs)
            expected = body['accessTuple']
            if expected['fullResourceName'] == a3v['PROJECT_RESOURCE']:
                # Use the documented project-ID spelling verified in A3Y.
                expected = {**expected, 'fullResourceName':
                            '//cloudresourcemanager.googleapis.com/projects/' + a3v['PROJECT']}
            status,result=scoped(method,host,'/v3beta/iam:troubleshoot?fields=accessTuple,overallAccessState',
                                 {'accessTuple': expected},12)
            require(status==200 and policy_tuple_matches(expected,result.get('accessTuple')),'POLICY_TUPLE_SCOPE')
            return status,result

    # Reuse the verified API, actAs, builder, service-agent and fresh tag checks.
    a3v['preflight'].__globals__['TAG_PATH']=path
    a3v['preflight'](PolicyQuotaAdapter(),request)


def main(args):
    phase='APPROVAL'
    write=None
    try:
        common,a3v,scope,helper,files=load()
        if len(args)==3 and args[0]=='--render-request':
            require(re.fullmatch(r'--source=[a-f0-9]{40}',args[1]) and
                    re.fullmatch(r'--attempt=[a-f0-9]{16}',args[2]),'RENDER_SCOPE')
            packet,closure=artifacts(common,helper['decode'])
            request=recipe(packet,{'sourceRevision':args[1].split('=',1)[1],'attempt':args[2].split('=',1)[1],
                                   'nodeSource':closure['node']['sourcePath']})
            print(common['sha'](helper['encode'](request)))
            return 0
        approval_pin=common['flags'](args,APPROVAL)
        phase='PACKET'
        packet,closure=artifacts(common,helper['decode'])
        phase='APPROVAL'
        approved=approval(approval_pin,common,helper,files)
        request=recipe(packet,{**approved,'nodeSource':closure['node']['sourcePath']})
        request_raw=helper['encode'](request)
        require(common['sha'](request_raw)==approved['recipeSha256'],'REQUEST_PIN')
        directory=STATE/('oldx-step05-v2-base-only-'+packet['inputs']['deployment/four-role/v2-custom-base-closure.json'])
        require(not os.path.lexists(directory),'ONE_SHOT_ALREADY_CLAIMED')
        phase='NODE_SECURITY'
        public=a3v['HTTP']('')
        node_security(common,public,closure,approved)
        phase='DEBIAN_SECURITY'
        debian_security(common,public)
        phase='AUTHORITY'
        token=helper['access_token']()
        transport=a3v['HTTP'](token)
        preflight(a3v,transport,scope['transport'](helper,token),request)
        common['fresh'](approved)
        phase='CLAIM'
        os.umask(0o077)
        write=common['journal'](directory,files,{'approvalSha256':approval_pin,'packetSha256':PACKET})
        a3v['save'](directory/'exact-request.json',request_raw)
        phase='SUBMIT'
        write('BUILD_INTENT',requestSha256=approved['recipeSha256'])
        status,operation=transport.json('POST','cloudbuild.googleapis.com',BUILD_PATH,request_raw,timeout=15)
        write('BUILD_HTTP',status=status)
        require(status in (200,201,202),'BUILD_ACK_UNCERTAIN')
        job=a3v['build_id'](operation)
        require(operation.get('metadata',{}).get('build',{}).get('status','QUEUED') in
                ('PENDING','QUEUED','WORKING','SUCCESS'),'BUILD_ACK_STATE')
        write('BUILD_ACCEPTED',buildId=job,operationName=operation['name'],publicationVerified=False,
              provenanceVerified=False,scanVerified=False,productEnabled=False,productionEnabled=False)
        print('V2_BASE_ACCEPTED_PENDING_INDEPENDENT_VERIFICATION')
        return 0
    except Exception:
        if write:
            try:
                write('HOLD',phase=phase)
            except Exception:
                pass
        print('V2_BASE_HOLD_PHASE='+phase,file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
