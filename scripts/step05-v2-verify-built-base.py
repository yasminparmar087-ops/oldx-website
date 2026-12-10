#!/usr/bin/env python3
"""Offline acceptance checks for a separately approved one-shot custom base build."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import subprocess

ROOT=Path(__file__).resolve().parents[1]
ASSETS=ROOT/'deployment/four-role'
REUSE=ROOT/'scripts/step05-a3v-managed-provenance.py'
REUSE_PIN='8e039920ace1ad9a2adf3fb19e438f4531e2e7bc3adac1df4ee95de1bb012f6c'
SCANNER_CUSTODY=ROOT/'scripts/step05-a3v-post-build.py'
SCANNER_CUSTODY_PIN='0ce82392045497c819ee053cad713e24785336e1dcc508bdb1e1d319bf23b7e8'
BUILD_LAUNCHER_PIN='64079be69b19d6e4511da034732f6760bb98f4e5c208ff8e2c617cfcb626de67'
SYFT_SHA='de3982edbbc250c4a40764c7b1f30bbf54b681f9b99391ee6b85bfdfa5d4dffe'
GRYPE_SHA='322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b'


def require(ok,label):
    if not ok:
        raise ValueError(label)


def verify_artifact(policy,statement,request,build,manifest_raw,config_raw):
    manifest,config=map(policy['decode'],(manifest_raw,config_raw))
    digest=policy['digest'](manifest_raw)
    config_sha=policy['digest'](config_raw)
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
    # The existing verifier accepts a subset of exact known subject formats.
    # Check the literal HTTPS form before passing its equivalent to that policy.
    if statement['subject']==[{'name':'https://'+image,'digest':{'sha256':digest}}]:
        statement={**statement,'subject':[{'name':image,'digest':{'sha256':digest}}]}
    policy['verify_statement'](statement,request,digest,build['id'])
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
    return digest,config_sha


def verify_scans(policy,sbom_raw,grype_raw,reference,config_id,now):
    require(policy['digest'](SCANNER_CUSTODY.read_bytes())==SCANNER_CUSTODY_PIN,'SCANNER_CUSTODY_PIN')
    scanner=runpy.run_path(str(SCANNER_CUSTODY))
    require(scanner['SYFT_SHA']==SYFT_SHA and scanner['GRYPE_SHA']==GRYPE_SHA,'SCANNER_TOOL_PIN')
    require(policy['decode'](sbom_raw)['descriptor']['name']=='syft','SCANNER_OR_DB_CUSTODY')
    scanner['verify_sbom'](sbom_raw,reference,'sha256:'+config_id)
    grype=policy['decode'](grype_raw)
    descriptor=grype['descriptor']
    db=descriptor['db']['status']
    require(descriptor['name']=='grype' and descriptor['version']=='0.122.1'
            and db['valid'] is True and isinstance(grype['matches'],list),'SCANNER_OR_DB_CUSTODY')
    built,_=scanner['db_metadata'](db,now)
    require(now-built<=timedelta(hours=48),'SCAN_DB_AGE_UNVERIFIED')
    require(all(m['vulnerability']['severity'] in ('Medium','Low','Negligible') for m in grype['matches']),
            'UNRESOLVED_FINDING')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--private-evidence-dir',type=Path,required=True)
    parser.add_argument('--approved-verifier-key-sha256',required=True)
    parser.add_argument('--approved-build-ack-sha256',required=True)
    args=parser.parse_args()
    phase='VERIFIER'
    try:
        import hashlib
        require(os.geteuid()!=0,'INDEPENDENT_NONROOT_VERIFIER')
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
        phase='INDEPENDENT_MATERIAL_AND_SCAN_RECEIPT'
        evidence_key=load('independent-verifier.pem',16384)
        require(sha(evidence_key)==args.approved_verifier_key_sha256 and sha(evidence_key)!=sha(key),
                'INDEPENDENT_TRUST_PIN')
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
            require(result.returncode==0,'INDEPENDENT_SIGNATURE')
        sbom,grype=load('syft.json',32*1024*1024),load('grype.json',32*1024*1024)
        materials=load('materials.json')
        labels=decode(load('config.json'))['config']['Labels']
        require(labels.get('org.oldx.step05.materials.sha256')==sha(materials)
                and labels.get('org.oldx.step05.source.revision')==source,'OCI_MATERIAL_BINDING')
        material_data=decode(materials)
        expected={Path(p['Filename']).name:p['SHA256'] for p in closure['packages'].values()}
        expected[closure['node']['sourcePath']]=closure['node']['sha256']
        require(material_data=={'packetSha256':base['PACKET'],'materials':expected},'MATERIALS_SET')
        now=datetime.now(timezone.utc)
        observed=datetime.fromisoformat(signed['checkedAt'].replace('Z','+00:00'))
        require(signed=={'schema':'bajuto.step05.v2.base.independent-verification.v1','checkedAt':signed['checkedAt'],
                         'buildId':build['id'],'child':reference,'configSha256':config_id,
                         'requestSha256':sha(request_raw),'materialsSha256':sha(materials),
                         'sbomSha256':sha(sbom),'grypeInputSbomSha256':sha(sbom),'grypeSha256':sha(grype),'syftToolSha256':SYFT_SHA,
                         'grypeToolSha256':GRYPE_SHA,'downloadedDigestVerified':True,'runtimeLinkageVerified':True,
                         'tlsPositiveAndNegativeVerified':True,'fileOwnershipAndSbomReconciled':True}
                and timedelta(0)<=now-observed<=timedelta(hours=24),'INDEPENDENT_RECEIPT_SCOPE')
        verify_scans(policy,sbom,grype,reference,config_id,now)
    except Exception:
        print('V2_BASE_VERIFICATION_HOLD_PHASE='+phase)
        return 1
    print('V2_BASE_VERIFIED_SOURCE_MATERIALS_PROVENANCE_SECURITY_REVIEW_REQUIRED')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
