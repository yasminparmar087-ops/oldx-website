#!/usr/bin/env python3
"""Authenticate current Debian security metadata against the reviewed base closure."""

from datetime import timedelta
from email.utils import parsedate_to_datetime
from hashlib import sha256
from io import BytesIO
import lzma
from pathlib import Path, PurePosixPath
import re
import runpy
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

ARCHIVE_HOST = 'deb.debian.org'
KEY_HOST = 'ftp-master.debian.org'
DIST = '/debian-security/dists/trixie-security/'
INDEX = 'main/binary-amd64/Packages.xz'
MAX_RELEASE = 512 * 1024
MAX_INDEX = 8 * 1024 * 1024
MAX_CATALOG = 32 * 1024 * 1024
VERIFY = runpy.run_path(str(Path(__file__).with_name('step05-v2-verify-base-inputs.py')))
check = VERIFY['check']


def get(api, host, path, cap):
    status, data = api.raw('GET', host, path, auth=False, accept='application/octet-stream',
                           cap=cap, timeout=15)
    check(status == 200 and 0 < len(data) <= cap, 'DEBIAN_METADATA_UNAVAILABLE')
    return data


def authenticate(release, keys, pin, now, minimum_date):
    try:
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            entry = home / 'InRelease'
            entry.write_bytes(release)
            keyrings, signers = [], set()
            for name, key in pin['keys'].items():
                armored = keys[name]
                check(sha256(armored).hexdigest() == key['sha256'], 'DEBIAN_SECURITY_KEY_PIN')
                keyring = home / (name + '.gpg')
                subprocess.run(['gpg', '--homedir', tmp, '--batch', '--dearmor', '--output', str(keyring)],
                               input=armored, capture_output=True, check=True, timeout=15)
                keyrings.append(keyring)
                signers.add((key['signer'], key['primary']))
            payload = VERIFY['verified_payload'](home, entry, keyrings, signers, home / 'Release')
    except (OSError, subprocess.SubprocessError):
        raise ValueError('DEBIAN_SECURITY_SIGNATURE') from None

    metadata = VERIFY['fields'](payload)
    check(pin['codename'] == metadata.get('Codename') == 'trixie-security'
          and metadata.get('Origin') == 'Debian' and metadata.get('Label') == 'Debian-Security'
          and metadata.get('Version') == '13' and 'amd64' in metadata.get('Architectures', '').split()
          and metadata.get('Acquire-By-Hash') == 'yes', 'DEBIAN_SECURITY_RELEASE_SCOPE')
    published = parsedate_to_datetime(metadata['Date'])
    expiry = parsedate_to_datetime(metadata['Valid-Until'])
    check(published.utcoffset() == expiry.utcoffset() == timedelta(0)
          and minimum_date <= published <= now + timedelta(minutes=5)
          and now < expiry <= published + timedelta(days=7), 'DEBIAN_SECURITY_RELEASE_FRESHNESS')
    check(pin['indexPath'] == INDEX, 'DEBIAN_SECURITY_INDEX_SCOPE')
    section = re.search(r'^SHA256:\n((?: [^\n]+\n)+)', payload, re.MULTILINE)
    check(section is not None, 'DEBIAN_SECURITY_CATALOG_BINDING')
    entries = [line.split() for line in section[1].splitlines() if line.split()[-1] == INDEX]
    check(len(entries) == 1 and len(entries[0]) == 3, 'DEBIAN_SECURITY_CATALOG_BINDING')
    digest, size, _ = entries[0]
    check(re.fullmatch('[0-9a-f]{64}', digest) and re.fullmatch('[1-9][0-9]{0,7}', size)
          and int(size) <= MAX_INDEX, 'DEBIAN_SECURITY_CATALOG_BINDING')
    return {'releaseDate': published.isoformat(), 'validUntil': expiry.isoformat(),
            'inReleaseSha256': sha256(release).hexdigest(), 'indexPath': INDEX,
            'indexSha256': digest, 'indexBytes': int(size)}


def catalog_comparison(raw, receipt, packages):
    check(len(raw) == receipt['indexBytes'] and sha256(raw).hexdigest() == receipt['indexSha256'],
          'DEBIAN_SECURITY_CATALOG_BINDING')
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024)
        data = decoder.decompress(raw, max_length=MAX_CATALOG + 1)
    except lzma.LZMAError:
        raise ValueError('DEBIAN_SECURITY_CATALOG_FORMAT') from None
    check(len(data) <= MAX_CATALOG and decoder.eof and not decoder.unused_data,
          'DEBIAN_SECURITY_CATALOG_FORMAT')

    retained, observed, seen, changes = set(), set(), set(), []
    deadline = monotonic() + 20

    def compare(left, operator, right):
        remaining = deadline - monotonic()
        check(remaining > 0, 'DEBIAN_SECURITY_COMPARISON_TIMEOUT')
        try:
            result = subprocess.run(['dpkg', '--compare-versions', left, operator, right],
                                    capture_output=True, timeout=min(2, remaining))
        except (OSError, subprocess.SubprocessError):
            raise ValueError('DEBIAN_SECURITY_VERSION_COMPARISON') from None
        check(result.returncode in (0, 1) and not result.stderr, 'DEBIAN_SECURITY_VERSION_COMPARISON')
        return result.returncode == 0

    for paragraph in data.decode('utf-8').split('\n\n'):
        row = VERIFY['fields'](paragraph)
        name = row.get('Package')
        if name not in packages or row.get('Architecture') not in ('all', 'amd64'):
            continue
        pin = packages[name]
        observed.add(name)
        version = row['Version']
        identity = (name, version, row['Architecture'])
        check(identity not in seen and len(seen) < 4096, 'DEBIAN_SECURITY_CATALOG_DUPLICATE_OR_LIMIT')
        seen.add(identity)
        if version == pin['Version'] or compare(version, 'eq', pin['Version']):
            same_bytes = all(row.get(key) == pin[key] for key in ('Architecture', 'SHA256', 'Size'))
            if pin['index'] == 'security':
                same_bytes = same_bytes and row.get('Filename') == pin['Filename']
            if same_bytes:
                retained.add(name)
            else:
                changes.append({'package': name, 'locked': pin['Version'], 'current': version,
                                'reason': 'SAME_VERSION_MATERIAL_CHANGED'})
        elif compare(version, 'gt', pin['Version']):
            changes.append({'package': name, 'locked': pin['Version'], 'current': version,
                            'reason': 'NEWER_SECURITY_VERSION'})
    for name, pin in packages.items():
        if pin['index'] == 'security' and name not in retained:
            changes.append({'package': name, 'locked': pin['Version'], 'reason': 'LOCKED_SECURITY_ROW_UNCONFIRMED'})
    return {'lockedPackagesCompared': len(packages), 'packageNamesInSecurityCatalog': len(observed),
            'lockedSecurityRowsMatched': sum(packages[name]['index'] == 'security' for name in retained),
            'changes': changes}


def fresh(api, pin, closure, closure_sha, now, instant):
    release = get(api, ARCHIVE_HOST, DIST + 'InRelease', MAX_RELEASE)
    keys = {name: get(api, KEY_HOST, '/keys/' + name, 64 * 1024) for name in pin['keys']}
    receipt = authenticate(release, keys, pin, now(), instant(pin['releaseDate']))
    path = str(PurePosixPath(INDEX).parent)
    catalog = get(api, ARCHIVE_HOST, DIST + path + '/by-hash/SHA256/' + receipt['indexSha256'],
                  receipt['indexBytes'])
    comparison = catalog_comparison(catalog, receipt, closure['packages'])
    if comparison['changes']:
        names = sorted({row['package'] for row in comparison['changes']})
        raise ValueError('DEBIAN_SECURITY_MATERIAL_CHANGED_' + '_'.join(names).upper().replace('-', '_'))
    return {**receipt, **comparison, 'checkedAt': now().isoformat(), 'closureSha256': closure_sha}
