#!/usr/bin/env python3
"""Offline authenticity check for the reviewed Debian fixes and Node source."""
from datetime import datetime, timezone
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile

LOCK = Path(__file__).resolve().parents[1]/'deployment/four-role/v2-custom-base-inputs.json'


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path, expected):
    with path.open('rb') as source:
        check(hashlib.file_digest(source,'sha256').hexdigest() == expected, 'INPUT_DIGEST')


def verified_payload(home, entry, keyrings, expected, output):
    cmd = ['gpgv','--homedir',str(home),'--status-fd','1','--output',str(output)]
    for key in keyrings:
        cmd += ['--keyring',str(key)]
    result = subprocess.run([*cmd,str(entry)],capture_output=True,check=True,timeout=20)
    signatures = { (parts[2],parts[-1]) for line in result.stdout.decode().splitlines()
                   if (parts := line.split())[:2] == ['[GNUPG:]','VALIDSIG'] }
    check(signatures == expected,'SIGNER_SET')
    return output.read_text()


def fields(record):
    return {key: value for line in record.splitlines()
            if not line.startswith(' ') and ': ' in line
            for key,value in [line.split(': ',1)]}


def verify(root):
    lock = json.loads(LOCK.read_bytes())
    debian, node = lock['debian'], lock['node']
    release, catalog = root/'InRelease', root/'Packages.xz'
    digest(release,debian['inReleaseSha256'])
    digest(catalog,debian['indexSha256'])
    signed = root/'node-shasums.asc'
    node_key = root/'node-release.kbx'
    digest(signed,node['checksumManifestSha256'])
    digest(node_key,node['officialKeyringSha256'])
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        keyrings, signers = [], set()
        for name,pin in debian['keys'].items():
            key = root/name
            digest(key,pin['sha256'])
            keyring = home/(name+'.gpg')
            subprocess.run(['gpg','--homedir',str(home),'--batch','--dearmor','--output',str(keyring),str(key)],
                           capture_output=True,check=True,timeout=15)
            keyrings.append(keyring)
            signers.add((pin['signer'],pin['primary']))
        release_text = verified_payload(home,release,keyrings,signers,home/'Release')
        shasums = verified_payload(home,signed,[node_key],{(node['signer'],node['signer'])},home/'NodeSHASUMS')
    check(fields(release_text)['Codename'] == debian['codename'],'CODENAME')
    from email.utils import parsedate_to_datetime
    expiry = parsedate_to_datetime(fields(release_text)['Valid-Until'])
    check(expiry.isoformat() == debian['validUntil'] and datetime.now(timezone.utc) < expiry,'EXPIRED_RELEASE')
    section = release_text.split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0]
    matches = [parts[:2] for line in section.splitlines()
               if len(parts := line.split()) == 3 and parts[2] == debian['indexPath']]
    check(matches == [[debian['indexSha256'],str(catalog.stat().st_size)]],'SIGNED_INDEX')
    selected = {}
    for row in lzma.open(catalog,'rt').read().split('\n\n'):
        record = fields(row)
        package = record.get('Package')
        if package in debian['packages']:
            check(package not in selected,'DUPLICATE_PACKAGE')
            selected[package] = {k:record[k] for k in debian['packages'][package]}
    check(selected == debian['packages'],'SIGNED_PACKAGE_SET')
    for package in selected.values():
        path = root/Path(package['Filename']).name
        check(path.stat().st_size == int(package['Size']),'DEB_SIZE')
        digest(path,package['SHA256'])
    check([line.split() for line in shasums.splitlines() if line.endswith('  '+node['sourcePath'])]
          == [[node['sha256'],node['sourcePath']]],'SIGNED_NODE_CHECKSUM')
    digest(root/node['sourcePath'],node['sha256'])


if __name__ == '__main__':
    try:
        check(len(sys.argv) == 2,'INPUT_DIRECTORY_REQUIRED')
        verify(Path(sys.argv[1]).resolve(strict=True))
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        sys.exit('V2_BASE_INPUTS_HOLD '+type(exc).__name__)
    print('V2_BASE_FIXED_INPUTS_AUTHENTICATED_SOURCE_ONLY')
