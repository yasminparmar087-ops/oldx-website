#!/usr/bin/env python3
"""Offline acceptance checks for a separately approved one-shot custom base build."""
import argparse
import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import tarfile
from urllib.parse import quote, urlencode

ROOT=Path(__file__).resolve().parents[1]
ASSETS=ROOT/'deployment/four-role'
REUSE=ROOT/'scripts/step05-a3v-managed-provenance.py'
REUSE_PIN='8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c'
SERIALIZATION=ROOT/'scripts/step05-a3v-recipe-continuation.py'
SERIALIZATION_PIN='8c51016799b99cf795ec934a0b785cc9527a5156b1ffd3c857641233f4eb5e54'
SCANNER_CUSTODY=ROOT/'scripts/step05-a3v-post-build.py'
SCANNER_CUSTODY_PIN='0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8'
BUILD_LAUNCHER_PIN='64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67'
SYFT_SHA='de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe'
OWNER_POLICY='step05-private-staging-single-owner-automated-base-v1'
OWNER_POLICY_COMMENT='7583358762'
OWNER_BUILD='9731857c-c455-4fd8-8cd6-f850bc0ae081'
OWNER_EVIDENCE={
    'aiTechnicalReviewSha256':'ai-technical-review.md',
    'runtimeLinkageSha256':'runtime-linkage.json',
    'tlsSha256':'tls-positive-negative.json',
    'sbomReconciliationSha256':'sbom-reconciliation.json',
    'tokenAttributionSha256':'token-attribution.json',
    'occurrenceAttributionSha256':'occurrence-attribution.json',
}
SERVICE_AGENT='service-38472235077@gcp-sa-cloudbuild.iam.gserviceaccount.com'
GRYPE_SHA='322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b'


RISK_COMMENT='7589462843'
RISK_SCOPE='private-default-off-base-evidence-and-source-build-packet-preparation-only'
RISK_REVIEW_COMMIT='2297f985f62f45fa3962fd5cafc0b16c5f02c884'
RISK_START='2026-12-10T14:34:35Z'
RISK_END='2026-12-11T14:34:35Z'
RISK_IMAGE='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base@sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
RISK_CONFIG='ae42088a109cae993713a5fe4f264a1433fbc83f6ddedb9e1ec37b5ffaba15df'
RISK_SBOM='9e21aa7fcb13d3daa696a7f1490790962e0185857aef96377ba6841f23ec0fbd'
RISK_SCAN='ce237ec08adb6bc6e6a365529de13e1c65948212c56cbfbd79fee306ffd33a57'
RISK_HIGH='d0970ff3c4b68aee725bbe033710bc8781ded6250cbc6d090e6f7edf077e89ea'
RISK_TOTALS={'High':10,'Medium':14,'Low':5,'Negligible':11}
RISK_HIGH_ROWS=(
    *((cve,package,'14.2.0-19')
      for cve in ('CVE-2026-95619','CVE-2026-102010')
      for package in ('gcc-14','libatomic1','libgcc-s1','libstdc++6')),
    ('CVE-2026-146837','libc6','2.41-12+deb13u6'),
    ('CVE-2026-146838','libc6','2.41-12+deb13u6'),
)


def require(ok,label):
    if not ok:
        raise ValueError(label)


def verify_build_provenance(policy,statement,request,build,digest):
    image,=request['images']
    output,=build['results']['images']
    require(build['status']=='SUCCESS' and build['projectId']=='oldx-staging'
            and build['serviceAccount']==request['serviceAccount'] and build['images']==[image]
            and build['sourceProvenance']['resolvedGitSource']==request['source']['gitSource']
            and output['name']==image and output['digest']=='sha256:'+digest,'BUILD_RESULT')
    require(build['timeout']==request['timeout'] and build['queueTtl']==request['queueTtl'],
            'BUILD_TIME_LIMITS')
    actual=build['steps']
    require(len(actual)==len(request['steps']) and all(
        step['id']==wanted['id'] and step['name']==wanted['name'] and step['status']=='SUCCESS'
        and step['timeout']==wanted['timeout']
        for step,wanted in zip(actual,request['steps'])),'BUILD_STEPS')
    if statement['subject']==[{'name':'https://'+image,'digest':{'sha256':digest}}]:
        statement={**statement,'subject':[{'name':image,'digest':{'sha256':digest}}]}
    definition=statement['predicate']['buildDefinition']
    external=definition['externalParameters']
    signed=policy['decode'](policy['decode_base64'](external['buildConfig']))
    if build['id']==OWNER_BUILD and 'sourceProvenance' in signed:
        statement=normalize_final_base_serialization(policy,statement,request,build,signed)
    policy['verify_statement'](statement,request,digest,build['id'])


def normalize_final_base_serialization(policy,statement,request,build,signed):
    # Accept only the exact hosted default-pool shape observed in the authenticated final build.
    require(policy['digest'](SERIALIZATION.read_bytes())==SERIALIZATION_PIN,'SERIALIZATION_HELPER_PIN')
    checks=runpy.run_path(str(SERIALIZATION))
    predicate=statement['predicate']
    definition=predicate['buildDefinition']
    external=definition['externalParameters']
    source=request['source']['gitSource']
    options={**request['options'],'pool':{},'workerRelease':'legacy'}
    system={'BUILD_ID':OWNER_BUILD,'LOCATION':'asia-south1','PROJECT_NUMBER':'38472235077',
            'SERVICE_ACCOUNT':request['serviceAccount'],
            'SERVICE_ACCOUNT_EMAIL':request['serviceAccount'].rsplit('/',1)[1]}
    require(set(signed)=={'options','sourceProvenance','steps','tags'}
            and set(external)=={'buildConfig','substitutions'} and external['substitutions']=={}
            and definition.get('internalParameters')=={'systemSubstitutions':system}
            and signed['tags']==build['tags']==request['tags']
            and signed['options']==build['options']==options
            and checks['steps_match'](signed,request) and checks['step_metadata_matches'](signed,build)
            and checks['matching_source_provenance'](signed,build,source),'FINAL_BUILD_SIGNED_SERIALIZATION')
    details=predicate['runDetails']['metadata']
    require(details['startedOn']==build['startTime'] and details['finishedOn']==build['finishTime']
            and all(checks['time_span'](step[field]) for step in signed['steps']
                    for field in ('timing','pullTiming')),'FINAL_BUILD_SIGNED_TIMING')
    require(all(check() for _,check in checks['dependency_checks'](lambda:definition,lambda:external,request)),
            'FINAL_BUILD_SIGNED_DEPENDENCIES')
    normalized={'steps':request['steps'],'options':request['options'],'tags':request['tags']}
    dependencies=[{**entry,'digest':{'sha1':source['revision']}}
                  if entry['uri'] in ('git+'+source['url'],'git+'+source['url']+'.git') else entry
                  for entry in definition['resolvedDependencies']]
    return {**statement,'predicate':{**predicate,'buildDefinition':{**definition,
        'externalParameters':{**external,'buildConfig':base64.b64encode(json.dumps(normalized).encode()).decode()},
        'resolvedDependencies':dependencies}}}



def verify_artifact(policy,statement,request,build,manifest_raw,config_raw):
    digest=policy['digest'](manifest_raw)
    verify_build_provenance(policy,statement,request,build,digest)
    return digest,verify_image_config(policy,manifest_raw,config_raw)


def verify_image_config(policy,manifest_raw,config_raw):
    manifest,config=map(policy['decode'],(manifest_raw,config_raw))
    config_sha=policy['digest'](config_raw)
    require(manifest['schemaVersion']==2 and manifest['mediaType'] in policy['MANIFEST_TYPES']
            and 'manifests' not in manifest and manifest['config']['digest']=='sha256:'+config_sha
            and manifest['config']['size']==len(config_raw) and manifest['layers']
            and config['architecture']=='amd64' and config['os']=='linux'
            and config['config']['User']=='65532:65532'
            and config['config']['Entrypoint']==['/nodejs/bin/node']
            and not config['config'].get('Cmd'),'DIRECT_LINUX_AMD64_RUNTIME')
    env=config['config']['Env']
    for name,value in {'SSL_CERT_FILE':'/etc/ssl/certs/ca-certificates.crt',
                       'SSL_CERT_DIR':'/etc/ssl/certs','OPENSSL_CONF':'/etc/ssl/openssl.cnf'}.items():
        require([item for item in env if item.startswith(name+'=')]==[name+'='+value],
                'RUNTIME_TRUST_CONFIGURATION')
    return config_sha


ARCHIVE_LIMIT=768*1024*1024


def archive_custody(path,config_id,decode,*,private=True):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as raw:
        info=os.fstat(raw.fileno())
        require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=ARCHIVE_LIMIT
                and (not private or info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600),
                'SCAN_ARCHIVE_FILE_SCOPE')
        digest=hashlib.file_digest(raw,'sha256').hexdigest()
        raw.seek(0)
        with tarfile.open(fileobj=raw,mode='r:') as archive:
            members={}
            for item in archive:
                require(item.name not in members and len(members)<4096,'SCAN_ARCHIVE_MEMBER_SET')
                members[item.name]=item

            def open_member(name, limit):
                filename=PurePosixPath(name)
                require(not filename.is_absolute() and '..' not in filename.parts and name==str(filename),
                        'SCAN_ARCHIVE_MEMBER_PATH')
                item=members[name]
                require(item.isfile() and 0<item.size<=limit,'SCAN_ARCHIVE_MEMBER_SCOPE')
                return archive.extractfile(item)

            with open_member('manifest.json',256*1024) as file:
                image,=decode(file.read())
            with open_member(image['Config'],256*1024) as file:
                config_raw=file.read()
            require(hashlib.sha256(config_raw).hexdigest()==config_id,'SCAN_ARCHIVE_CONFIG')
            config=decode(config_raw)
            diffids=config['rootfs']['diff_ids']
            layers=image['Layers']
            require(len(diffids)==len(layers)>0 and len(set(layers))==len(layers),'SCAN_ARCHIVE_LAYER_COUNT')
            expanded=0
            for name,diffid in zip(layers,diffids):
                with open_member(name,ARCHIVE_LIMIT) as layer:
                    compressed=layer.read(2)==b'\x1f\x8b'
                    layer.seek(0)
                    with (gzip.GzipFile(fileobj=layer) if compressed else layer) as contents:
                        layer_hash=hashlib.sha256()
                        while chunk:=contents.read(1024*1024):
                            expanded+=len(chunk)
                            require(expanded<=ARCHIVE_LIMIT,'SCAN_ARCHIVE_EXPANDED_LIMIT')
                            layer_hash.update(chunk)
                require('sha256:'+layer_hash.hexdigest()==diffid,'SCAN_ARCHIVE_LAYER_DIFFID')
    return config_raw,digest


def archive_scan_input(policy,sbom_raw,reference,config_id,record,archive_sha):
    sbom=policy['decode'](sbom_raw)
    source=sbom['source']['metadata']['userInput']
    path=record['sourcePath']
    require(re.fullmatch(r'/var/tmp/oldx-pinned-scan-[A-Za-z0-9_]+/image.tar',path)
            and source in (path,'docker-archive:'+path),'SBOM_ARCHIVE_INPUT')
    require(record=={'child':reference,'configSha256':config_id,'archiveSha256':archive_sha,
                     'sourcePath':path,'sbomSha256':policy['digest'](sbom_raw)},'SBOM_ARCHIVE_CUSTODY')
    return source



def candidate_risk_disposition(policy,*,scope,build_id,reference,config_id,sbom_raw,grype_raw,now):
    require(scope==RISK_SCOPE and build_id==OWNER_BUILD,'RISK_APPROVAL_SCOPE')
    start,end=(datetime.fromisoformat(value.replace('Z','+00:00')) for value in (RISK_START,RISK_END))
    require(now.tzinfo is not None and start<=now<end,'RISK_APPROVAL_WINDOW')
    require(reference==RISK_IMAGE and config_id==RISK_CONFIG,'RISK_CANDIDATE_IDENTITY')
    digest=policy['digest']
    require(digest(sbom_raw)==RISK_SBOM and digest(grype_raw)==RISK_SCAN,'RISK_SCAN_BYTES')
    matches=policy['decode'](grype_raw)['matches']
    require(isinstance(matches,list) and len(matches)==40
            and Counter(row['vulnerability']['severity'] for row in matches)==RISK_TOTALS,'RISK_FINDING_COUNTS')
    high=[row for row in matches if row['vulnerability']['severity']=='High']
    rows=tuple((row['vulnerability']['id'],row['artifact']['name'],row['artifact']['version']) for row in high)
    canonical=json.dumps(high,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
    require(rows==RISK_HIGH_ROWS and digest(canonical)==RISK_HIGH,'RISK_EXACT_HIGH_ROWS')
    return {'ownerApprovalComment':RISK_COMMENT,'accountableOwner':'Yasmin Parmar','scope':RISK_SCOPE,
            'reviewCommit':RISK_REVIEW_COMMIT,'approvedAt':RISK_START,'expiresAt':RISK_END,
            'highRowsSha256':RISK_HIGH,'findingCounts':dict(RISK_TOTALS)}



def verify_scans(policy,sbom_raw,grype_raw,reference,config_id,now,*,archive_record=None,archive_sha=None,
                 candidate_risk_scope=None,build_id=None):
    require(policy['digest'](SCANNER_CUSTODY.read_bytes())==SCANNER_CUSTODY_PIN,'SCANNER_CUSTODY_PIN')
    scanner=runpy.run_path(str(SCANNER_CUSTODY))
    require(scanner['SYFT_SHA']==SYFT_SHA and scanner['GRYPE_SHA']==GRYPE_SHA,'SCANNER_TOOL_PIN')
    require(policy['decode'](sbom_raw)['descriptor']['name']=='syft','SCANNER_OR_DB_CUSTODY')
    scan_input=reference if archive_record is None else archive_scan_input(
        policy,sbom_raw,reference,config_id,archive_record,archive_sha)
    scanner['verify_sbom'](sbom_raw,scan_input,'sha256:'+config_id)
    grype=policy['decode'](grype_raw)
    descriptor=grype['descriptor']
    db=descriptor['db']['status']
    require(descriptor['name']=='grype' and descriptor['version']=='0.122.1'
            and db['valid'] is True and isinstance(grype['matches'],list),'SCANNER_OR_DB_CUSTODY')
    built,_=scanner['db_metadata'](db,now)
    require(now-built<=timedelta(hours=48),'SCAN_DB_AGE_UNVERIFIED')
    if candidate_risk_scope is not None:
        require(archive_record is not None,'RISK_ARCHIVE_CUSTODY')
        return candidate_risk_disposition(policy,scope=candidate_risk_scope,build_id=build_id,
                     reference=reference,config_id=config_id,sbom_raw=sbom_raw,grype_raw=grype_raw,now=now)
    require(all(m['vulnerability']['severity'] in ('Medium','Low','Negligible') for m in grype['matches']),
            'UNRESOLVED_FINDING')


def supplemented_scan_sbom(policy,original,record,closure):
    document=policy['decode'](original)
    require(record['sbomSha256']==policy['digest'](original),'SUPPLEMENT_ORIGINAL_SBOM')
    packages=record['packages']
    rows=record['files']
    owned={row['source'] for row in rows if row['source'] in closure['runtimePackages']}
    require(owned==set(packages) and owned and closure['stable']['codename']=='trixie',
            'SUPPLEMENT_PACKAGE_COVERAGE')
    known={(entry['name'],entry['version']) for entry in document['artifacts'] if entry['type']=='deb'}
    ids={entry['id'] for entry in document['artifacts']}
    new=[]
    for name,control in sorted(packages.items()):
        pin=closure['packages'][name]
        version=pin['Version']
        require(control['debSha256']==pin['SHA256'] and control['version']==version
                and control['architecture']==pin['Architecture']
                and re.fullmatch(r'[a-z0-9+.-]+',control['source'])
                and re.fullmatch(r'[a-zA-Z0-9.+:~_-]+',control['sourceVersion']),'SUPPLEMENT_PACKAGE_PIN')
        if (name,version) in known:
            continue
        files=[row for row in rows if row['source']==name]
        identifier=hashlib.sha256(('step05-deb:'+pin['SHA256']).encode()).hexdigest()[:16]
        require(identifier not in ids,'SUPPLEMENT_PACKAGE_ID')
        ids.add(identifier)
        qualifiers=urlencode({'arch':pin['Architecture'],'distro':'debian-13'},quote_via=quote)
        entries=[]
        for row in files:
            entry={'path':row['path'],'isConfigFile':False}
            if row['kind']=='sha256':
                entry['digest']={'algorithm':'sha256','value':row['value']}
            entries.append(entry)
        new.append({'id':identifier,'name':name,'version':version,'type':'deb',
                    'foundBy':'step05-authenticated-debian-file-ownership','language':'','licenses':[],'cpes':[],
                    'locations':[{'path':row['path'],'accessPath':row['path']} for row in files],
                    'purl':f'pkg:deb/debian/{name}@{quote(version,safe="")}?{qualifiers}',
                    'metadataType':'dpkg-archive-entry','metadata':{
                        'package':name,'source':control['source'],'sourceVersion':control['sourceVersion'],
                        'architecture':pin['Architecture'],'version':version,'files':entries}})
    if not new:
        return original,[]
    distro={'id':'debian','versionID':'13','versionCodename':'trixie'}
    require(document.get('distro') in ({},distro),'SUPPLEMENT_DISTRO_CONFLICT')
    # Record Debian context from the reviewed lock. Raw Syft and its original source/distro fields are retained separately.
    corrected={**document,'distro':distro,'artifacts':[ *document['artifacts'],*new ]}
    raw=(json.dumps(corrected,sort_keys=True,separators=(',',':'))+'\n').encode()
    return raw,[row['name'] for row in new]



PAB_START='2026-12-10T14:48:26Z'
PAB_WINDOW=('2026-12-10T12:28:32.726523Z','2026-12-10T12:29:32.726523Z')
PAB_COLLECTOR_PIN='1f3b1ea3d796ff91f956eef3158cc932665aba739a1ab40a7845bd5526e55f65'
PAB_INPUTS={
    'admissionSha256':('001-AUTHORITY_ADMISSION.json','08a6a056f9125950a36a597c3e35f96db0b593a93abc5e71bc2427cf7c4f31fd'),
    'buildSha256':('build.json','a1406947a79877d208cdec7d3da2656f2d3ff0e22940992910aecbeb42fa47f7'),
    'provenanceSha256':('provenance.json','f79e5856cc06ba6651acc8d3b6f095ed637a3b7c7727ec9be15c84c1a655165c'),
    **{kind+'AuditSha256':(kind+'-audit.json','37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570')
       for kind in ('token','occurrence')},
}


def pab_window(now):
    start,end=(datetime.fromisoformat(value.replace('Z','+00:00')) for value in (PAB_START,RISK_END))
    require(now.tzinfo is not None and start<=now<end,'PAB_APPROVAL_WINDOW')


def pab_collector():
    path=ROOT/'scripts/step05-v2-collect-final-base.py'
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==PAB_COLLECTOR_PIN,'PAB_COLLECTOR_PIN')
    namespace={'__file__':str(path),'__name__':'step05_pab_collector'}
    exec(compile(raw,str(path),'exec'),namespace)
    return namespace


def corrected_occurrence_matches(policy,raw):
    rows=policy['decode'](raw)
    require(type(rows) is list and len(rows)<=10,'PAB_CORRECTED_AUDIT_SHAPE')
    collector=pab_collector()
    require(all(isinstance(row,dict) and row.get('logName')==
                'projects/oldx-staging/logs/cloudaudit.googleapis.com%2Fdata_access' for row in rows),
            'PAB_CORRECTED_AUDIT_LOG')
    require(len({row.get('insertId') for row in rows})==len(rows),'PAB_CORRECTED_DUPLICATE_EVENT')
    return [row for row in rows if collector['attributable']('occurrence',row,*PAB_WINDOW)]


def candidate_pab_disposition(policy,load,*,scope,build,reference,now):
    require(scope==RISK_SCOPE and build['id']==OWNER_BUILD and build['projectId']=='oldx-staging'
            and reference==RISK_IMAGE,'PAB_CANDIDATE_SCOPE')
    pab_window(now)
    pins={field:policy['digest'](load(name)) for field,(name,_) in PAB_INPUTS.items()}
    require(pins=={field:pin for field,(_,pin) in PAB_INPUTS.items()},'PAB_RETAINED_EVIDENCE_PIN')
    corrected=load('occurrence-audit-corrected.json')
    matches=corrected_occurrence_matches(policy,corrected)
    return {'ownerApprovalComment':'7589915641','accountableOwner':'Yasmin Parmar','scope':RISK_SCOPE,
            'approvedAt':PAB_START,'expiresAt':RISK_END,'buildId':OWNER_BUILD,'child':reference,
            'correctedWindowStart':PAB_WINDOW[0],'correctedWindowEnd':PAB_WINDOW[1],
            **pins,'correctedOccurrenceAuditSha256':policy['digest'](corrected),
            'tokenAttribution':'UNATTRIBUTED',
            'occurrenceAttribution':'ATTRIBUTED_SUCCESS' if matches else 'UNATTRIBUTED'}


def owner_receipt_fields(policy,load,approval_pin,key_pin,ack_pin,build,request_sha,reference,*,pab=None):
    sha,decode=policy['digest'],policy['decode']
    approval_raw=load('owner-verification-approval.json',16384)
    require(sha(approval_raw)==approval_pin,'OWNER_APPROVAL_PIN')
    approval=decode(approval_raw)
    review_pin=approval['evidenceReviewSha256']
    require(build['id']==OWNER_BUILD and build['projectId']=='oldx-staging'
            and approval=={
                'policy':OWNER_POLICY,'policyApprovalComment':OWNER_POLICY_COMMENT,
                'accountableOwner':'Yasmin Parmar','project':'oldx-staging',
                'buildId':OWNER_BUILD,'child':reference,'requestSha256':request_sha,
                'buildAckSha256':ack_pin,'ownerReceiptKeySha256':key_pin,
                'keyPurpose':'Step05 private staging base receipt only',
                'dedicatedOwnerCustodyVerified':True,'commonOwnerControlRiskAccepted':True,
                'independentThirdPartyVerification':False,'evidenceReviewSha256':review_pin,
            },'OWNER_VERIFICATION_SCOPE')
    review_raw=load('owner-evidence-review.json',16384)
    require(sha(review_raw)==review_pin,'OWNER_EVIDENCE_REVIEW_PIN')
    review=decode(review_raw)
    evidence={key:load(file) for key,file in OWNER_EVIDENCE.items()
              if pab is None or key not in ('tokenAttributionSha256','occurrenceAttributionSha256')}
    pab_field={'candidatePabEvidenceLimitation':pab} if pab is not None else {}
    require(review=={'buildId':OWNER_BUILD,'child':reference,'technicalReviewer':'ChatGPT',**pab_field,
                     **{key:sha(raw) for key,raw in evidence.items()}},
            'OWNER_EVIDENCE_REVIEW_BINDING')

    for name,permission,target in (() if pab is not None else (
        ('token-attribution.json','iam.serviceAccounts.getAccessToken',build['serviceAccount']),
        ('occurrence-attribution.json','containeranalysis.occurrences.create','projects/oldx-staging'),
    )):
        field='tokenAttributionSha256' if name.startswith('token-') else 'occurrenceAttributionSha256'
        attribution=decode(evidence[field])
        raw_sha=sha(load(name.replace('-attribution.json','-audit.json')))
        require(attribution=={
            'buildId':OWNER_BUILD,'child':reference,'actor':SERVICE_AGENT,'target':target,
            'permission':permission,'disposition':'ATTRIBUTED_SUCCESS','auditEvidenceSha256':raw_sha,
        },'OWNER_PAB_ACTION_ATTRIBUTION')
    return {'verificationModel':OWNER_POLICY,'ownerApprovalSha256':approval_pin,
            'evidenceReviewSha256':review_pin,'independentThirdPartyVerification':False,**pab_field}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--private-evidence-dir',type=Path,required=True)
    parser.add_argument('--approved-verifier-key-sha256',required=True)
    parser.add_argument('--approved-build-ack-sha256',required=True)
    parser.add_argument('--owner-approval-sha256',help='Exact approved staging-only owner verification record digest')
    parser.add_argument('--candidate-risk-scope',choices=[RISK_SCOPE],
                        help='Apply the exact time-limited private OFF disposition in Issue #17')
    parser.add_argument('--candidate-pab-evidence-limitation',action='store_true')
    parser.add_argument('--prepare-unsigned-owner-receipt',action='store_true')
    args=parser.parse_args()
    phase='VERIFIER'
    try:
        import hashlib
        require(os.geteuid()!=0,'NONROOT_VERIFIER_REQUIRED')
        require(args.candidate_risk_scope is None or args.owner_approval_sha256 is not None,
                'RISK_REQUIRES_OWNER_CONTROLLED_VERIFICATION')
        require(not (args.candidate_pab_evidence_limitation or args.prepare_unsigned_owner_receipt)
                or (args.owner_approval_sha256 and args.candidate_risk_scope
                    and args.candidate_pab_evidence_limitation),'PAB_REQUIRES_SCOPED_OWNER_VERIFICATION')
        sha=lambda raw:hashlib.sha256(raw).hexdigest()
        require(sha(REUSE.read_bytes())==REUSE_PIN,'VERIFIER_PIN')
        policy=runpy.run_path(str(REUSE))
        load=lambda name,size=4194304:policy['bounded_read'](args.private_evidence_dir/name,size,private=True)
        decode=policy['decode']
        phase='REQUEST'
        launcher_path=ROOT/'scripts/step05-v2-base-final-once.py'
        require(sha(launcher_path.read_bytes())==BUILD_LAUNCHER_PIN,'LAUNCHER_PIN')
        launcher=runpy.run_path(str(launcher_path))
        base, _, _, _, _, _, closure, request, expected_raw=launcher['exact_request']()
        ack_raw=load('004-BUILD_ACCEPTED.json')
        require(sha(ack_raw)==args.approved_build_ack_sha256,'BUILD_ACK_PIN')
        ack=decode(ack_raw)
        intent=decode(load('002-BUILD_INTENT.json'))
        request_raw=load('exact-request.json')
        approval_raw=load('approval.json')
        require(request_raw==expected_raw and ack['event']=='BUILD_ACCEPTED'
                and intent['event']=='BUILD_INTENT'
                and ack['mechanismSha256']==intent['mechanismSha256']==BUILD_LAUNCHER_PIN
                and ack['attempt']==intent['attempt']==launcher['ATTEMPT']
                and ack['requestSha256']==intent['requestSha256']==launcher['REQUEST_SHA']
                and ack['packetSha256']==intent['packetSha256']==base['PACKET']
                and intent['approvalSha256']==ack['approvalSha256']==sha(approval_raw),'REQUEST_RECEIPT')
        freshness=ack['debianSecurityFreshness']
        started=datetime.fromisoformat(intent['at'].replace('Z','+00:00'))
        require(freshness==intent['debianSecurityFreshness'] and freshness['changes']==[]
                and freshness['lockedPackagesCompared']==len(closure['packages'])
                and freshness['lockedSecurityRowsMatched']==sum(
                    pkg['index']=='security' for pkg in closure['packages'].values())
                and freshness['closureSha256']==sha((ASSETS/'v2-custom-base-closure.json').read_bytes())
                and datetime.fromisoformat(freshness['checkedAt'])<=started
                <datetime.fromisoformat(freshness['validUntil']),'DEBIAN_FRESHNESS_RECEIPT')
        source=launcher['SOURCE']
        phase='PROVENANCE'
        build=decode(load('build.json'))
        require(ack['buildId']==build['id'],'BUILD_ID')
        key=(ASSETS/'a3v-google-hosted-worker-v1.pem').read_bytes()
        statement=policy['authenticated_statement'](decode(load('provenance.json')),key)
        digest,config_id=verify_artifact(policy,statement,request,build,load('manifest.json'),load('config.json'))
        reference=request['images'][0].rsplit(':',1)[0]+'@sha256:'+digest
        phase='MATERIAL_AND_SCAN_RECEIPT'
        pab=None
        owner_fields={}
        schema='bajuto.step05.v2.base.independent-verification.v1'
        public_pem='independent-verifier.pem'
        if args.owner_approval_sha256 is not None:
            phase='OWNER_VERIFICATION_APPROVAL_AND_EVIDENCE'
            if args.candidate_pab_evidence_limitation:
                collector=pab_collector()
                require(args.approved_verifier_key_sha256==collector['PEM']
                        and args.approved_build_ack_sha256==collector['ACK'],'PAB_OWNER_KEY_OR_ACK_PIN')
                pab=candidate_pab_disposition(policy,load,scope=args.candidate_risk_scope,build=build,
                                              reference=reference,now=datetime.now(timezone.utc))
            owner_fields=owner_receipt_fields(policy,load,args.owner_approval_sha256,
                                              args.approved_verifier_key_sha256,args.approved_build_ack_sha256,
                                              build,sha(request_raw),reference,pab=pab)
            schema='bajuto.step05.v2.base.owner-automated-verification.v1'
            public_pem='owner-verifier.pem'
        phase='RECEIPT_SIGNATURE'
        evidence_key=load(public_pem,16384)
        require(sha(evidence_key)==args.approved_verifier_key_sha256 and sha(evidence_key)!=sha(key),
                'RECEIPT_PUBLIC_KEY_PIN')
        if not args.prepare_unsigned_owner_receipt:
            raw=load('verification.json')
            signed=decode(raw)
            # Both files are owner-private and bounded. OpenSSL verifies the exact
            # receipt bytes, not a parsed or reserialized representation.
            signature=load('verification.sig',16384)
            import tempfile
            with tempfile.TemporaryDirectory() as work:
                pub,sig=Path(work)/'public.pem',Path(work)/'signature.bin'
                pub.write_bytes(evidence_key)
                sig.write_bytes(signature)
                result=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',str(pub),'-signature',str(sig)],
                                      input=raw,capture_output=True,timeout=10,check=False,
                                      env={'PATH':'/usr/bin:/bin','OPENSSL_CONF':'/dev/null','LC_ALL':'C'})
                require(result.returncode==0,'RECEIPT_SIGNATURE_INVALID')
        phase='MATERIAL_AND_SCAN_RECEIPT'
        sbom=load('syft.json',32*1024*1024)
        scan_sbom=sbom
        grype=load('grype.json',32*1024*1024)
        archive_record,archive_sha=None,None
        archive_path=args.private_evidence_dir/'image.tar'
        if os.path.lexists(archive_path) or os.path.lexists(args.private_evidence_dir/'scanner-archive.json'):
            _,archive_sha=archive_custody(archive_path,config_id,decode)
            archive_record=decode(load('scanner-archive.json',16384))
        corrected_path=args.private_evidence_dir/'corrected-sbom.json'
        corrected_scan_path=args.private_evidence_dir/'corrected-grype.json'
        corrected_present=os.path.lexists(corrected_path) or os.path.lexists(corrected_scan_path)
        if owner_fields and build['id']==OWNER_BUILD:
            require(archive_record is not None,'SUPPLEMENT_REVIEW_SCOPE')
            record=decode(load('sbom-reconciliation.json'))
            require(record['child']==reference and record['archiveSha256']==archive_sha
                    and record['classification']=='AUTHENTICATED_IMMUTABLE_IMAGE_FILE_SET'
                    and record['fileDigestsMatched'] is True,'SUPPLEMENT_RECONCILIATION_SCOPE')
            archive_scan_input(policy,sbom,reference,config_id,archive_record,archive_sha)
            expected_sbom,added=supplemented_scan_sbom(policy,sbom,record,closure)
            require(added==record['supplementedPackages'] and bool(added)==corrected_present
                    and sha(expected_sbom)==record['grypeInputSbomSha256'],'SUPPLEMENTED_SBOM_PIN')
            if added:
                scan_sbom=load('corrected-sbom.json',32*1024*1024)
                require(scan_sbom==expected_sbom,'SUPPLEMENTED_SBOM_BYTES')
                archive_record={**archive_record,'sbomSha256':sha(scan_sbom)}
                grype=load('corrected-grype.json',32*1024*1024)
                distro=decode(grype)['distro']
                require(distro['name'].lower()=='debian' and str(distro['version'])=='13',
                        'CORRECTED_GRYPE_DISTRO')
        else:
            require(not corrected_present,'SUPPLEMENT_REVIEW_SCOPE')
        materials=load('materials.json')
        labels=decode(load('config.json'))['config']['Labels']
        require(labels.get('org.oldx.step05.materials.sha256')==sha(materials)
                and labels.get('org.oldx.step05.source.revision')==source,'OCI_MATERIAL_BINDING')
        material_data=decode(materials)
        expected={Path(p['Filename']).name:p['SHA256'] for p in closure['packages'].values()}
        expected[closure['node']['sourcePath']]=closure['node']['sha256']
        require(material_data=={'packetSha256':base['PACKET'],'materials':expected},'MATERIALS_SET')
        now=datetime.now(timezone.utc)
        checked_at=now.isoformat() if args.prepare_unsigned_owner_receipt else signed['checkedAt']
        observed=datetime.fromisoformat(checked_at.replace('Z','+00:00'))
        if pab is not None:
            pab_window(observed)
        phase='SCAN_AND_RISK_DISPOSITION'
        risk=verify_scans(policy,scan_sbom,grype,reference,config_id,now,archive_record=archive_record,
                          archive_sha=archive_sha,candidate_risk_scope=args.candidate_risk_scope,build_id=build['id'])
        risk_fields={'candidateRiskDisposition':risk} if risk is not None else {}
        if risk is not None:
            start=datetime.fromisoformat(RISK_START.replace('Z','+00:00'))
            require(start<=observed,'RISK_RECEIPT_PREDATES_APPROVAL')
        phase='VERIFICATION_RECEIPT'
        expected={**owner_fields,**risk_fields,'schema':schema,'checkedAt':checked_at,
                         'buildId':build['id'],'child':reference,'configSha256':config_id,
                         'requestSha256':sha(request_raw),'materialsSha256':sha(materials),
                         'sbomSha256':sha(sbom),'grypeInputSbomSha256':sha(scan_sbom),'grypeSha256':sha(grype),'syftToolSha256':SYFT_SHA,
                         'grypeToolSha256':GRYPE_SHA,'downloadedDigestVerified':True,'runtimeLinkageVerified':True,
                         'tlsPositiveAndNegativeVerified':True,'fileOwnershipAndSbomReconciled':True}
        if not args.prepare_unsigned_owner_receipt:
            require(signed==expected and timedelta(0)<=now-observed<=timedelta(hours=24),
                    'VERIFICATION_RECEIPT_SCOPE')
        if risk is not None:
            require(datetime.now(timezone.utc)<datetime.fromisoformat(RISK_END.replace('Z','+00:00')),
                    'RISK_APPROVAL_WINDOW')
        if args.prepare_unsigned_owner_receipt:
            raw=(json.dumps(expected,sort_keys=True,separators=(',',':'))+'\n').encode()
            fd=os.open(args.private_evidence_dir/'verification.unsigned.json',
                       os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            print('V2_BASE_UNSIGNED_RECEIPT_SHA256='+sha(raw))
            return 0
    except Exception:
        print('V2_BASE_VERIFICATION_HOLD_PHASE='+phase)
        return 1
    if pab is not None:
        print('V2_BASE_PAB_EVIDENCE_LIMITATION_VERIFIED_TOKEN_'+pab['tokenAttribution']
              +'_OCCURRENCE_'+pab['occurrenceAttribution'])
    if args.candidate_risk_scope is not None:
        print('V2_BASE_EXACT_RISK_DISPOSITION_VERIFIED_PRIVATE_OFF_EVIDENCE_AND_PACKET_PREPARATION_ONLY_PRODUCT_PRODUCTION_OFF')
    elif args.owner_approval_sha256 is not None:
        print('V2_BASE_OWNER_CONTROLLED_AUTOMATED_VERIFICATION_PASS_PRIVATE_STAGING_ONLY_PRODUCT_PRODUCTION_OFF')
    else:
        print('V2_BASE_VERIFIED_SOURCE_MATERIALS_PROVENANCE_SECURITY_REVIEW_REQUIRED')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
