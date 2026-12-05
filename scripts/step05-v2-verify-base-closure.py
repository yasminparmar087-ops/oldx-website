#!/usr/bin/env python3
"""Authenticate both Debian indexes and all locked packages plus the Node source."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import lzma
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

PREVIOUS = runpy.run_path(str(Path(__file__).with_name('step05-v2-verify-base-inputs.py')))
check, digest = PREVIOUS['check'], PREVIOUS['digest']
fields, verified_payload = PREVIOUS['fields'], PREVIOUS['verified_payload']
LOCK = PREVIOUS['LOCK'].with_name('v2-custom-base-closure.json')


def index(root, pin, *, security):
    release, catalog = root/'InRelease', root/'Packages.xz'
    digest(release,pin['inReleaseSha256'])
    digest(catalog,pin['indexSha256'])
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        keyrings, signers=[],set()
        for name,key in pin['keys'].items():
            digest(root/name,key['sha256'])
            keyring=home/(name+'.gpg')
            subprocess.run(['gpg','--homedir',str(home),'--batch','--dearmor','--output',str(keyring),str(root/name)],
                           capture_output=True,check=True,timeout=15)
            keyrings.append(keyring)
            signers.add((key['signer'],key['primary']))
        payload=verified_payload(home,release,keyrings,signers,home/'Release')
    metadata=fields(payload)
    check(metadata['Codename']==pin['codename'],'CODENAME')
    if security:
        expiry=parsedate_to_datetime(metadata['Valid-Until'])
        check(expiry.isoformat()==pin['validUntil'] and datetime.now(timezone.utc)<expiry,'VALID_UNTIL')
    else:
        check(metadata['Version']==pin['version'],'DEBIAN_POINT_RELEASE')
    section=payload.split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0]
    rows=[parts[:2] for line in section.splitlines()
          if len(parts:=line.split())==3 and parts[2]==pin['indexPath']]
    check(rows==[[pin['indexSha256'],str(catalog.stat().st_size)]],'SIGNED_INDEX')
    result={}
    for row in lzma.open(catalog,'rt').read().split('\n\n'):
        record=fields(row)
        if 'Package' in record:
            key=(record['Package'],record['Version'])
            check(key not in result,'INDEX_DUPLICATE')
            result[key]=record
    return result


def verify(stable, security, debs, node_root):
    lock=json.loads(LOCK.read_bytes())
    floors=json.loads(PREVIOUS['LOCK'].read_bytes())
    indexes={'stable':index(stable,lock['stable'],security=False),
             'security':index(security,floors['debian'],security=True)}
    for package, pin in lock['packages'].items():
        label=pin['index']
        record=indexes[label][(package,pin['Version'])]
        check(all(record[k]==v for k,v in pin.items() if k!='index'),'PACKAGE_METADATA')
        path=debs/Path(pin['Filename']).name
        check(path.stat().st_size==int(pin['Size']),'PACKAGE_SIZE')
        digest(path,pin['SHA256'])
    for package,pin in floors['debian']['packages'].items():
        check(lock['packages'][package]=={'index':'security',**pin},'FIX_PIN_DRIFT')
    check(set(lock['runtimePackages'])<=set(lock['packages']),'RUNTIME_CLOSURE')
    node=lock['node']
    signed=node_root/'node-shasums.asc'
    keyring=node_root/'node-release.kbx'
    digest(keyring,node['officialKeyringSha256'])
    digest(signed,node['checksumManifestSha256'])
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        shasums=verified_payload(home,signed,[keyring],{(node['signer'],node['signer'])},home/'SHASUMS')
    check([line.split() for line in shasums.splitlines() if line.endswith('  '+node['sourcePath'])]
          ==[[node['sha256'],node['sourcePath']]],'NODE_SIGNED_SOURCE')
    digest(node_root/node['sourcePath'],node['sha256'])


if __name__=='__main__':
    try:
        check(len(sys.argv)==5,'EXPECTED_STABLE_SECURITY_DEBS_NODE_DIRECTORIES')
        verify(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError) as exc:
        sys.exit('V2_BASE_CLOSURE_HOLD '+type(exc).__name__)
    print('V2_BASE_CLOSURE_PACKAGE_BYTES_AND_NODE_SOURCE_AUTHENTICATED')
