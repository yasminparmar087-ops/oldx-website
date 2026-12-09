#!/usr/bin/env python3
"""Offline candidate pin generation from exact, independently downloaded public Node inputs."""
from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
CLOSURE=ROOT/'deployment/four-role/v2-custom-base-closure.json'
MINIMUM_DAY=date(2026,12,9)
MINIMUM_VERSION=(24,23,0)


def need(ok,label):
    if not ok:
        raise ValueError(label)


def sha(path):
    import hashlib
    with path.open('rb') as source:
        return hashlib.file_digest(source,'sha256').hexdigest()


def latest(index,advisory,release,today):
    need(today>=MINIMUM_DAY,'POST_ADVISORY_DATE_REQUIRED')
    releases=[]
    for row in index:
        match=re.fullmatch(r'v(24)\.(\d+)\.(\d+)',row['version'])
        if match:
            releases.append((tuple(map(int,match.groups())),row))
    version,row=max(releases,key=lambda item:item[0])
    version_text='v'+'.'.join(map(str,version))
    heading=re.search(rb'<h2\b[^>]*>\s*<a\b[^>]*>\s*(\d{4}-\d{2}-\d{2}), Version '
                      +re.escape(version_text[1:].encode())+rb' ',release)
    need(heading is not None,'OFFICIAL_RELEASE_POST_DATE_REQUIRED')
    published=date.fromisoformat(heading[1].decode())
    indexed=date.fromisoformat(row['date'])
    need(version>MINIMUM_VERSION and MINIMUM_DAY<=published<=today and version_text.encode() in advisory
         and row['security'] is True and 0<=(published-indexed).days<=2,
         'OFFICIAL_FIXED_RELEASE_UNAVAILABLE')
    return version_text,published,indexed


def candidate(directory,today):
    lock=json.loads(CLOSURE.read_bytes())
    old=lock['node']
    advisory=directory/'advisory.html'
    index=directory/'index.json'
    release=directory/'release.html'
    for path in (advisory,index,release):
        need(path.stat().st_size<=4*1024*1024,'PUBLIC_METADATA_SIZE')
    version,published,indexed=latest(json.loads(index.read_bytes()),advisory.read_bytes(),release.read_bytes(),today)
    name='node-'+version+'.tar.xz'
    archive=directory/name
    checksum=directory/'node-shasums.asc'
    keyring=directory/'node-release.kbx'
    need(checksum.stat().st_size<=1024*1024 and archive.stat().st_size<=96*1024*1024,'SOURCE_INPUT_SIZE')
    need(sha(keyring)==old['officialKeyringSha256'],'RELEASE_KEYRING_ROTATION_REQUIRES_REVIEW')
    signer=old['signer']
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        out=home/'SHASUMS'
        result=subprocess.run(['gpgv','--homedir',str(home),'--status-fd','1','--keyring',str(keyring),
                               '--output',str(out),str(checksum)],capture_output=True,check=True,timeout=20)
        entries=[line.split() for line in result.stdout.decode().splitlines() if line.startswith('[GNUPG:] VALIDSIG ')]
        need(len(entries)==1 and entries[0][2]==entries[0][-1]==signer,'TRUSTED_SIGNER_ROTATION_REQUIRES_REVIEW')
        date_signed=datetime.fromtimestamp(int(entries[0][4]),timezone.utc).date()
        need(MINIMUM_DAY-timedelta(days=1)<=date_signed<=today and abs((published-date_signed).days)<=2,
             'RELEASE_SIGNATURE_DATE')
        matches=[line.split() for line in out.read_text().splitlines() if line.endswith('  '+name)]
    archive_hash=sha(archive)
    need(matches==[[archive_hash,name]],'SIGNED_ARCHIVE_SHA')
    return {'schema':'bajuto.step05.v2.node-refresh-candidate.v1','executionApproved':False,
            'previousClosureSha256':sha(CLOSURE),'officialAdvisorySha256':sha(advisory),'indexSha256':sha(index),
            'officialReleasePostSha256':sha(release),'indexDate':indexed.isoformat(),
            'sourceDateEpoch':int(entries[0][4]),'published':published.isoformat(),
            'node':{**old,'release':'https://nodejs.org/dist/'+version+'/','sourcePath':name,
                    'sha256':archive_hash,'checksumManifestSha256':sha(checksum)}}


def main(args):
    try:
        need(len(args)==1,'INPUT_DIRECTORY')
        today=datetime.now(timezone.utc).date()
        need(today>=MINIMUM_DAY,'POST_ADVISORY_DATE_REQUIRED')
        result=candidate(Path(args[0]).resolve(strict=True),today)
    except Exception:
        print('V2_NODE_REFRESH_HOLD',file=sys.stderr)
        return 1
    print(json.dumps(result,indent=2))
    return 0


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
