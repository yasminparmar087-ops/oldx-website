#!/usr/bin/env python3
"""Finish file ownership, scanner coverage and pending PAB reads from the retained base bundle."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import runpy
import stat
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[1]
COLLECTOR_PIN='1f3b1ea3d796ff91f956eef3158cc932665aba739a1ab40a7845bd5526e55f65'
VERIFIER_PIN='1f498b35d0dc84d6cf707e5148a9222721e69755f9d755b8c97e9891b2e0bf4d'
CHECKPOINT=Path('/var/tmp/oldx-final-base-verification-5e85291d27f349c6/local-digest-custody-recovery-7588355841')
NEXT='runtime-file-set-recovery-7588723435'
PACKAGE_CACHE=Path('/tmp/oldx-reconciliation-debian-7588723435')
PINS={
    'image.tar':'37f0b6a03e7a1f65e8b282155c6f66e38b6ce97c84dc6a0f727e86f5bf42ab2a',
    'syft.json':'83a6aa864d4278b01671349cf4ffc6434d21b883db383f4b0275d1460734811b',
    'grype.json':'38a58fd11fc5c0081366f5c2ceaf87c98fcbde9084f1e5318921bfdb2d6627ee',
    'grype-db.json':'1f0f6abe3aa0dc02843a3823f88ca62a624133c7185ffb21b5c31175c9256c13',
    'runtime-linkage.json':'756d07ce8400724091be7ffa11fb254d80de83d0a262c443b671d6dd8b6398b5',
    'tls-positive-negative.json':'ef6fb9371c9e3311203d731e2d589caeef4d9819b46155669110a7ded9c4672a',
    'scanner-archive.json':'2c0c855a6e913a89daab589c8e40178078da9158be9e29e97d5ac0ffb5f7b499',
    'materials.json':'922e31fe673356b2c5070d3fc38e2e2610be5b251873c8e0a0266ba8636f1836',
    'config.json':'ae42088a109cae993713a5fe4f264a1433fbc83f6ddedb9e1ec37b5ffaba15df',
}
RUNTIME_PROJECTION=('etc/hostname','etc/hosts','etc/resolv.conf')


def require(ok,label):
    if not ok:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_pinned(name, digest):
    path=ROOT/'scripts'/name
    require(sha(path.read_bytes())==digest,'SOURCE_PIN')
    return runpy.run_path(str(path))


def image_files(path,decode,safe_path):
    # The caller authenticated this archive and its layer DiffIDs before reading the overlay.
    files={}
    whiteouts=[]
    with tarfile.open(path,mode='r:') as archive:
        with archive.extractfile('manifest.json') as file:
            image,=decode(file.read())
        for layer in image['Layers']:
            additions={}
            removals=set()
            opaque=set()
            with archive.extractfile(layer) as raw:
                compressed=raw.read(2)==b'\x1f\x8b'
                raw.seek(0)
                with (gzip.GzipFile(fileobj=raw) if compressed else raw) as contents:
                    with tarfile.open(fileobj=contents,mode='r|') as entries:
                        for item in entries:
                            if item.isdir():
                                continue
                            name=safe_path(item.name)
                            item_path=PurePosixPath(name)
                            leaf=item_path.name
                            parent=str(item_path.parent)
                            if leaf.startswith('.wh.'):
                                require(item.isfile() and item.size==0,'OCI_WHITEOUT_FORMAT')
                                whiteouts.append(name)
                                if leaf=='.wh..wh..opq':
                                    opaque.add(parent)
                                else:
                                    require(leaf[4:] not in ('','.','..'),'OCI_WHITEOUT_PATH')
                                    removals.add(str(item_path.with_name(leaf[4:])))
                                continue
                            require(name not in additions,'IMMUTABLE_LAYER_DUPLICATE')
                            if item.issym():
                                additions[name]=('symlink',item.linkname)
                            else:
                                require(item.isfile(),'IMMUTABLE_LAYER_FILE_TYPE')
                                with entries.extractfile(item) as data:
                                    additions[name]=('sha256',hashlib.file_digest(data,'sha256').hexdigest())
            for name in tuple(files):
                parents={str(parent) for parent in PurePosixPath(name).parents}
                if name in removals or (parents & (removals|opaque)):
                    del files[name]
            require(not any(str(parent) in additions for name in additions for parent in PurePosixPath(name).parents),
                    'IMMUTABLE_LAYER_PATH_CONFLICT')
            files.update(additions)
    return files,whiteouts


def read_inputs(directory,expected_uid,pins):
    read_flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    raw={}
    for name,expected in pins.items():
        fd=os.open(name,read_flags,dir_fd=directory)
        with os.fdopen(fd,'rb') as file:
            info=os.fstat(file.fileno())
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600
                    and info.st_uid==expected_uid and 0<info.st_size<=64*1024*1024,'RETAINED_INPUT_SCOPE')
            data=file.read(info.st_size+1)
        require(len(data)==info.st_size and (expected is None or sha(data)==expected),'RETAINED_INPUT_PIN')
        raw[name]=data
    return raw


def diagnose(args,summary,stack):
    c=load_pinned('step05-v2-collect-final-base.py',COLLECTOR_PIN)
    v=load_pinned('step05-v2-verify-built-base.py',VERIFIER_PIN)
    helper=c['pinned']('scripts/step05-a3v-post-build.py',v['SCANNER_CUSTODY_PIN'])
    policy=c['pinned']('scripts/step05-a3v-managed-provenance.py',v['REUSE_PIN'])
    launcher=c['pinned']('scripts/step05-v2-base-final-once.py',v['BUILD_LAUNCHER_PIN'])
    _,_,_,_,_,_,closure,_,request_raw=launcher['exact_request']()
    decode=policy['decode']
    user=pwd.getpwnam('bajuto-dev')
    fd=os.open(CHECKPOINT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    stack.callback(os.close,fd)
    info=os.fstat(fd)
    require(stat.S_IMODE(info.st_mode)==0o700 and info.st_uid==user.pw_uid,'RETAINED_BUNDLE_SCOPE')
    pins={**c['RECOVERY_BUNDLE'],**PINS,'owner-verifier.pem':c['PEM'],
          '004-BUILD_ACCEPTED.json':c['ACK'],'exact-request.json':sha(request_raw),
          'approval.json':None,'001-AUTHORITY_ADMISSION.json':None,'002-BUILD_INTENT.json':None}
    require(set(os.listdir(fd))==set(pins),'RUNTIME_FILE_SET_CHECKPOINT')
    raw=read_inputs(fd,user.pw_uid,pins)
    ack=decode(raw['004-BUILD_ACCEPTED.json'])
    require(ack['buildId']==c['BUILD'] and ack['approvalSha256']==sha(raw['approval.json'])
            and ack['requestSha256']==sha(request_raw),'RETAINED_BUILD_BINDING')
    for name,event in (('001-AUTHORITY_ADMISSION.json','AUTHORITY_ADMISSION'),('002-BUILD_INTENT.json','BUILD_INTENT')):
        record=decode(raw[name])
        require(record['event']==event and all(record[k]==ack[k] for k in
                ('attempt','packetSha256','mechanismSha256','requestSha256','approvalSha256')),
                'RETAINED_ADMISSION_SCOPE')

    scratch=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-base-reconcile-',dir='/tmp')))
    archive=scratch/'image.tar'
    helper['save'](archive,raw['image.tar'])
    config_id=PINS['config.json']
    config,archive_sha=v['archive_custody'](archive,config_id,decode)
    require(config==raw['config.json'],'RETAINED_ARCHIVE_CONFIG')
    archive_record=decode(raw['scanner-archive.json'])
    ref=c['REFERENCE']
    scan_input=v['archive_scan_input'](policy,raw['syft.json'],ref,config_id,archive_record,archive_sha)
    old_scan=decode(raw['grype.json'])
    require(old_scan['matches']==[] and len(decode(raw['syft.json'])['artifacts'])==3,'INITIAL_SCAN_CHECKPOINT')
    files,whiteouts=image_files(archive,decode,c['safe_path'])
    summary.update(immutableEntries=len(files),whiteoutMarkers=whiteouts,
                   containerProjectionPathsAbsent=['/'+path for path in RUNTIME_PROJECTION if path not in files])
    controls={}
    env={'HOME':user.pw_dir,'PATH':'/usr/bin:/bin','LC_ALL':'C','GRYPE_DB_AUTO_UPDATE':'false',
         'GRYPE_CHECK_FOR_APP_UPDATE':'false'}
    cached=PACKAGE_CACHE if PACKAGE_CACHE.is_dir() and not PACKAGE_CACHE.is_symlink() else None
    packages=c['package_files'](closure,files,helper,env,scratch,
                                package_metadata=controls,cached_packages=cached)
    summary['fileSetDifference']={'archiveOnly':sorted(set(files)-set(packages)),
                                  'recipeOnly':sorted(set(packages)-set(files))}
    rows=c['reconcile'](files,packages,decode(raw['syft.json']))
    receipt={'classification':'AUTHENTICATED_IMMUTABLE_IMAGE_FILE_SET','child':ref,
             'archiveSha256':archive_sha,'sbomSha256':PINS['syft.json'],'fileDigestsMatched':True,
             'packages':controls,'files':rows}
    corrected,added=v['supplemented_scan_sbom'](policy,raw['syft.json'],receipt,closure)
    receipt.update(supplementedPackages=added,grypeInputSbomSha256=sha(corrected))
    summary.update(fileReconciliation='PASS',shippedDebianPackages=sorted(controls),
                   supplementedPackages=added,grypeInputSbomSha256=sha(corrected),
                   originalGrypeMatches=0,originalSyftPackages=3)
    if args.diagnose_only:
        require(os.geteuid()!=0,'OFFLINE_DIAGNOSIS_NONROOT_ONLY')
        return 'OFFLINE_FILE_AND_PACKAGE_CHECKS_PASS'

    # Only the still-missing scan and audit reads may cross this exclusive claim.
    os.mkdir(NEXT,mode=0o700,dir_fd=fd)
    output=os.open(NEXT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
    stack.callback(os.close,output)
    require(os.fstat(output).st_uid==0,'OUTPUT_DIRECTORY_OWNER')
    target=Path(f'/proc/{os.getpid()}/fd/{output}')

    def put(name,value):
        data=value if isinstance(value,bytes) else (json.dumps(value,sort_keys=True)+'\n').encode()
        descriptor=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=output)
        with os.fdopen(descriptor,'wb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.fsync(output)

    def evidence(command, environment, name, timeout):
        return helper['evidence_call'](command,environment,target/name,timeout)

    try:
        for name,data in raw.items():
            put(name,data)
        put('sbom-reconciliation.json',receipt)
        now=datetime.now(timezone.utc)
        summary['phase']='CORRECTED_SCAN'
        if added:
            put('corrected-sbom.json',corrected)
            tool=helper['GRYPE']
            require(helper['protected'](tool),'GRYPE_TOOL_SCOPE')
            binary=helper['pinned'](tool,v['GRYPE_SHA'],128*1024*1024)
            # A separate read-only staging area exposes only the binary and the corrected SBOM to the nonroot account.
            run=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-corrected-grype-',dir='/var/tmp')))
            for name,data,mode in (('grype',binary,0o550),('corrected-sbom.json',corrected,0o440)):
                file=run/name
                helper['save'](file,data)
                os.chown(file,0,user.pw_gid)
                file.chmod(mode)
            os.chown(run,0,user.pw_gid)
            run.chmod(0o710)
            command=['/usr/sbin/runuser','-u',user.pw_name,'--',str(run/'grype')]
            db=decode(helper['capture'](command+['db','status','-o','json'],env,30))
            built,schema=helper['db_metadata'](db,now)
            require(db['valid'] is True and (now-built).total_seconds()<=172800,'GRYPE_DB_HOLD')
            put('corrected-grype-db.json',db)
            scan=evidence(command+['sbom:'+str(run/'corrected-sbom.json'),'-o','json'],env,'corrected-grype.json',600)
            require(len(scan)<=c['LIMIT'] and (run/'corrected-sbom.json').read_bytes()==corrected,'GRYPE_INPUT')
            result=decode(scan)
            require(result['distro']['name'].lower()=='debian'
                    and str(result['distro']['version'])=='13','CORRECTED_GRYPE_DISTRO')
            summary['scan']=helper['scan_summary'](corrected,scan,scan_input,'sha256:'+config_id,(built,schema))
            blocking=[{'id':c['safe_label'](match['vulnerability'].get('id')),
                       'severity':c['safe_label'](match['vulnerability'].get('severity')),
                       'package':c['safe_label'](match.get('artifact',{}).get('name'))}
                      for match in result['matches']
                      if match['vulnerability'].get('severity') not in ('Medium','Low','Negligible')]
            if blocking:
                summary['reviewFindings']=blocking[:50]
            v['verify_scans'](policy,corrected,scan,ref,config_id,datetime.now(timezone.utc),
                archive_record={**archive_record,'sbomSha256':sha(corrected)},archive_sha=archive_sha)
        else:
            v['verify_scans'](policy,raw['syft.json'],raw['grype.json'],ref,config_id,now,
                archive_record=archive_record,archive_sha=archive_sha)
            summary['scan']='RETAINED_INITIAL_SCAN'
        summary['phase']='BOUNDED_PAB_AUDIT'
        require(all(helper['protected'](path) for path in (helper['SDK'],helper['CONFIG']))
                and helper['CONFIG'].is_dir() and not helper['CONFIG'].stat().st_mode & 0o077,'OWNER_SDK_SCOPE')
        sdk_env,_=helper['environment'](helper['CONFIG'])
        sdk=[str(helper['SDK']),'--quiet','--account='+helper['OWNER'],'--project=oldx-staging']
        c['audit'](decode(raw['build.json']),summary,decode,evidence,put,sdk,sdk_env)
        require(all(summary['audit'].get(kind,{}).get('disposition')=='ATTRIBUTED_PENDING_AI_REVIEW'
                    for kind in c['METHODS']),'PAB_ATTRIBUTION_HOLD')
    finally:
        for name in os.listdir(output):
            os.chown(name,user.pw_uid,user.pw_gid,dir_fd=output,follow_symlinks=False)
        os.fchown(output,user.pw_uid,user.pw_gid)
        print('PRIVATE_EVIDENCE_DIRECTORY='+str(CHECKPOINT/NEXT))
    return 'COLLECTED_PENDING_CHATGPT_REVIEW'


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--diagnose-only',action='store_true',help='Offline archive/package comparison, without scan or audit')
    args=parser.parse_args()
    os.umask(0o077)
    summary={'checkpoint':'7588723435','phase':'RETAINED_IMMUTABLE_FILES','audit':{},'result':'HOLD',
             'receiptSigned':False,'productEnabled':False,'productionEnabled':False}
    try:
        require((os.geteuid()!=0)==args.diagnose_only,'EXACT_OFFLINE_OR_OWNER_ROOT_MODE')
        with ExitStack() as stack:
            summary['result']=diagnose(args,summary,stack)
    except Exception as error:
        label=str(error)
        summary['reason']=label if re.fullmatch(r'[A-Z][A-Z0-9_]{0,79}',label) else type(error).__name__
    print(json.dumps(summary,sort_keys=True))
    return int(summary['result']=='HOLD')


if __name__=='__main__':
    raise SystemExit(main())
