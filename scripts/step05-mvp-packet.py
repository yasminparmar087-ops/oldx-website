"""Offline Phase 4 request compiler. No SDK, tokens, approval interpretation or dispatch."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import quote

PROPOSAL = '384399ecac866aa368fe95188ad1f9ef15e23b17cb93f23be9c35221eedf7dd4'
SOURCE = '4c7dbd66efa7a4d542e094b400bd3e216a7d5f11'
DECISION = '4deddfdbfc8bf256f1e3dab539f231f9b2c67dbddb4662a1f423bbdc716faf10'
BASE = 'c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
RISK = dict(manifest='58cff04e042d3e03dc321061ab1a66eeb3a8a4802d46edd0faf7e4a910c4ec1a',
            delta='e4a74ad04fa4e69ef9a7833612d948dfefc547fd42453c1965c02176d6254028',
            baseReport='e7246ddce9067922b7070faa43d07cf403a24fe739cf5e25737abfc030297a91',
            exclusiveEnd='2026-12-14T06:22:59Z', historicalDecision=7648420038)
P, N = 'bajuto-step05-synth', '888378486197'
PROJECT = 'projects/'+P
LOCATION = PROJECT+'/locations/asia-south1'
REPO = P+'-images'
BUCKET = P+'-step05-v2-'+N
SA = 'bajuto-step05-build@'+P+'.iam.gserviceaccount.com'
MEMBER = 'serviceAccount:'+SA
REGISTRY = 'asia-south1-docker.pkg.dev/'+P+'/'+REPO
WINDOW = ['2026-12-13T'+t+':00+00:00' for t in ('14:58','17:58','18:18','19:58')]
ROOT = Path(__file__).resolve().parents[1]


def need(condition, label):
    if not condition:
        raise ValueError(label)


def pin(path):
    need(path.is_file() and not path.is_symlink(),'MISSING_OR_LINKED_RECEIPT')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bound(path, expected):
    data = path.read_bytes()
    need(not path.is_symlink() and hashlib.sha256(data).hexdigest()==expected,'RECEIPT_DRIFT')
    return json.loads(data)


def inputs(home):
    candidates = [p for p in home.glob('step05-review-*/phase4-review-*/proposal.json')
                  if not p.parent.is_symlink() and not p.parent.parent.is_symlink() and pin(p)==PROPOSAL]
    need(len(candidates)==1,'EXACT_PRIVATE_PROPOSAL_REQUIRED')
    path = candidates[0]
    proposal = bound(path,PROPOSAL)
    need(proposal['decision']==pin(ROOT/'docs/STEP05_PHASE4.md')==DECISION and
         proposal['revision']==SOURCE and proposal['executionAllowed'] is False and
         proposal['project']==P and proposal['number']==N and proposal['proposedUTC']==WINDOW and
         proposal['copyBinaryPinMatches'] is True,'PROPOSAL_SCOPE')
    folder = path.parent
    release = bound(folder/'release.json',proposal['release'])
    need(release['executionAllowed'] is False and release['revision']==SOURCE and
         release['archiveSha256']==proposal['archive']==pin(folder/'source.tgz') and
         proposal['publicResponse']==pin(folder.parent/'phase4-public-version1.json'),'INPUT_DRIFT')
    return folder,proposal,release


def operation(method,url,body,inverse):
    return dict(method=method,url=url,body=body,inverse=inverse)


def policy_change(before,binding,after=None):
    """Produce a v3 ETag update, or reverse just this delta after verified readback."""
    need(before.get('etag') and all(MEMBER not in item['members']
         for item in before.get('bindings',[])),'PREEXISTING_BUILDER_ACCESS')
    desired = dict(before,version=3,bindings=before.get('bindings',[])+[binding])
    if after is not None:
        need(after.get('etag') and after['etag']!=before['etag'] and
             dict(after,etag=before['etag'])==desired,'CONCURRENT_POLICY_CHANGE')
        return dict(before,etag=after['etag'],version=3,bindings=before.get('bindings',[]))
    return desired


def build_request(release,generation,readback):
    need(isinstance(generation,str) and re.fullmatch('[1-9][0-9]{0,18}',generation)
         and int(generation)<2**63 and hashlib.sha256(readback).hexdigest()==release['archiveSha256'],
         'SOURCE_GENERATION')
    build = release['build']
    storage = build['source']['storageSource']
    need(storage==dict(bucket=BUCKET,object='step05/build/'+release['archiveSha256']+'.tgz',
                       generation='VERIFIED_GENERATION_REQUIRED'),'SOURCE_SCOPE')
    return dict(build,source=dict(storageSource=dict(storage,generation=generation)))


def attachments(release,subjects):
    images = release['build']['images']
    need(set(subjects)==set(images) and len(set(subjects.values()))==len(images)==4,'SUBJECT_SET')
    output = {}
    for role,service in release['services'].items():
        obj = json.loads(json.dumps(service))
        container = obj['spec']['template']['spec']['containers'][0]
        image = container['image'].split('@')[0]
        tags = [name for name in images if name.split(':')[0]==image]
        need(len(tags)==1 and image.startswith(REGISTRY+'/'),'ROLE_SUBJECT')
        digest = subjects[tags[0]]
        need(re.fullmatch('sha256:[0-9a-f]{64}',digest) and digest!='sha256:'+BASE,'DIGEST')
        container['image'] = image+'@'+digest
        output[role]=obj
    need(len({x['spec']['template']['spec']['containers'][0]['image'] for x in output.values()})==4,
         'DUPLICATE_ROLE')
    return output


def packet(proposal,release,now):
    start,end,_,finish = map(dt.datetime.fromisoformat,WINDOW)
    need(finish<=dt.datetime.fromisoformat(proposal['originalRecoveryExpiry']) and
         finish<dt.datetime.fromisoformat(RISK['exclusiveEnd'].replace('Z','+00:00')),'RECOVERY_LIMIT')
    need(now<end-dt.timedelta(minutes=90),'INSUFFICIENT_WINDOW_NO_ROLLOVER')
    build = release['build']
    need(release['base']==REGISTRY+'/oldx-step05-v2-custom-base@sha256:'+BASE and
         build['serviceAccount']==PROJECT+'/serviceAccounts/'+SA and len(build['steps'])==4
         and build['options']['requestedVerifyOption']=='VERIFIED','BUILD_SCOPE')
    obj = build['source']['storageSource']['object']
    need(obj=='step05/build/'+release['archiveSha256']+'.tgz','OBJECT_SCOPE')
    iam='https://iam.googleapis.com/v1/'+PROJECT
    ar='https://artifactregistry.googleapis.com/v1/'+LOCATION+'/repositories'
    storage='https://storage.googleapis.com/storage/v1/b/'+BUCKET
    project='https://cloudresourcemanager.googleapis.com/v1/'+PROJECT
    ops = [
        operation('POST','https://serviceusage.googleapis.com/v1/projects/'+N+'/services:batchEnable',
                  dict(serviceIds=proposal['missingOnlyApis']),'Subtract already enabled before consent. Skip empty. Disable only owned unused delta after dependency proof.'),
        operation('POST',ar+'?repositoryId='+REPO,dict(format='DOCKER',dockerConfig=dict(immutableTags=True)),
                  'Preserve immutable dependencies. Only remove proven empty owned repository.'),
        operation('POST',iam+'/serviceAccounts',dict(accountId='bajuto-step05-build',serviceAccount={}),
                  'Disable owned UID after settlement. No key creation.')]
    grants=[]
    condition='request.time >= timestamp("2026-12-13T14:58:00Z") && request.time < timestamp("2026-12-13T17:58:00Z")'
    for name,rights,resource in (
        ('Step05SourceGet',['storage.objects.get'],storage+'/iam'),
        ('Step05ImageIO',['artifactregistry.repositories.'+p+'Artifacts' for p in ('download','upload')],ar+'/'+REPO),
        ('Step05BuildLog',['logging.logEntries.create'],project)):
        role = dict(title=name,stage='GA',includedPermissions=rights)
        ops.append(operation('POST',iam+'/roles',dict(roleId=name,role=role),
                             'Retire only this owned role after unbinding and verifying no other use.'))
        expression=condition
        if name=='Step05SourceGet':
            expression+=' && resource.name == "projects/_/buckets/'+BUCKET+'/objects/'+obj+'"'
        binding=dict(role=PROJECT+'/roles/'+name,members=[MEMBER],
                     condition=dict(title=name,expression=expression))
        bucket = name=='Step05SourceGet'
        grants.append(dict(read=resource+('?optionsRequestedPolicyVersion=3' if bucket else ':getIamPolicy'),
                           write=resource+('' if bucket else ':setIamPolicy'),method='PUT' if bucket else 'POST',
                           version=3,addOnly=binding,reverse='policy_change with exact post-write ETag'))
    copy=['gcrane','cp','asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base@sha256:'+BASE,
          release['base'].split('@')[0]+':base-'+BASE[:12]]
    upload=operation('POST',storage.replace('/storage/v1/','/upload/storage/v1/')+
                     '/o?uploadType=media&ifGenerationMatch=0&name='+quote(obj,safe=''),'@source.tgz',
                     'DELETE '+storage+'/o/'+quote(obj,safe='')+'?generation={generation}&ifGenerationMatch={generation}')
    batch=operation('POST','https://cloudbuild.googleapis.com/v1/'+LOCATION+'/builds',build,
                    'Cancel owned pending build by ID, settle, revoke grants, reconcile all outputs.')
    services=operation('POST','https://asia-south1-run.googleapis.com/apis/serving.knative.dev/v1/namespaces/'+P+'/services',
                       release['services'],'Pin each named OFF revision 100% by resourceVersion. No latest or tags.')
    return dict(executionAllowed=False,proposal=PROPOSAL,compiler=pin(Path(__file__)),
                scope=pin(ROOT/'docs/STEP05_RELEASE_DECISION.md'),decision=DECISION,
                risk=RISK,operator=proposal['actor'],windows=WINDOW,expiry=proposal['originalRecoveryExpiry'],
                priorPolicy=proposal['priorPolicy'],anticipatedOnly=proposal['anticipatedPairs'],
                release=proposal['release'],source=proposal['archive'],setup=ops,copy=copy,upload=upload,
                grants=grants,oneBuild=batch,privateOffAfterIndependentReview=services,
                inverseBilling=proposal['recoveryRequestHash'],budget=proposal['budget'])


def main():
    os.umask(0o077)
    folder,proposal,release=inputs(Path.home())
    data=packet(proposal,release,dt.datetime.now(dt.timezone.utc))
    out=Path(tempfile.mkdtemp(prefix='release-decision-',dir=folder.parent))/'packet.json'
    with out.open('x') as f:
        json.dump(data,f,indent=2,sort_keys=True)
    print('Private decision file',out)
    print('PHASE4_PACKET_ONLY',pin(out),'NO_AUTHORITY')


if __name__=='__main__':
    try:
        main()
    except ValueError as e:
        raise SystemExit('HOLD '+str(e) if re.fullmatch('[A-Z_]+',str(e)) else 'HOLD invalid record')
    except (OSError,KeyError,TypeError):
        raise SystemExit('HOLD missing private evidence')
