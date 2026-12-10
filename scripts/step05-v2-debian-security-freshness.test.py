"""Focused offline tests for authenticating and comparing Debian security metadata."""

from datetime import datetime, timezone
from hashlib import sha256
import lzma
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

CHECK = runpy.run_path(str(Path(__file__).with_name('step05-v2-debian-security-freshness.py')))
NOW = datetime(2026, 12, 10, 10, tzinfo=timezone.utc)
MIN_DATE = datetime(2026, 12, 9, tzinfo=timezone.utc)
INDEX = CHECK['INDEX']
PIN = {'codename': 'trixie-security', 'indexPath': INDEX, 'keys': {}}
MATERIAL = {'Version': '1:2.0-1', 'Architecture': 'amd64', 'Size': '42',
            'SHA256': 'a' * 64, 'Filename': 'pool/updates/libcompile.deb'}


def compressed(*rows):
    return lzma.compress('\n\n'.join('\n'.join(f'{key}: {value}' for key, value in row.items())
                                     for row in rows).encode())


def compare(raw, packages):
    receipt = {'indexBytes': len(raw), 'indexSha256': sha256(raw).hexdigest()}
    return CHECK['catalog_comparison'](raw, receipt, packages)


class SecurityFreshnessTest(unittest.TestCase):
    def test_authentic_metadata_can_change_without_package_drift(self):
        raw = compressed({'Package': 'libcompile', **MATERIAL},
                         {'Package': 'unrelated', **MATERIAL, 'Version': '99'})
        payload = ('Origin: Debian\nLabel: Debian-Security\nCodename: trixie-security\nVersion: 13\n'
                   'Architectures: amd64\nAcquire-By-Hash: yes\n'
                   'Date: Thu, 10 Dec 2026 09:00:00 UTC\n'
                   'Valid-Until: Thu, 17 Dec 2026 09:00:00 UTC\n'
                   f'SHA256:\n {sha256(raw).hexdigest()} {len(raw)} {INDEX}\n')
        with patch.dict(CHECK['VERIFY'], {'verified_payload': lambda *args: payload}):
            receipt = CHECK['authenticate'](b'new signed bytes', {}, PIN, NOW, MIN_DATE)
            with self.assertRaisesRegex(ValueError, 'RELEASE_FRESHNESS'):
                CHECK['authenticate'](b'expired bytes', {}, PIN,
                                      datetime(2026, 12, 17, 9, tzinfo=timezone.utc), MIN_DATE)
            with self.assertRaisesRegex(ValueError, 'RELEASE_FRESHNESS'):
                CHECK['authenticate'](b'rollback bytes', {}, PIN, NOW,
                                      datetime(2026, 12, 10, 9, 1, tzinfo=timezone.utc))
        packages = {'libcompile': {**MATERIAL, 'index': 'security'},
                    'runtime-stable': {**MATERIAL, 'index': 'stable'}}
        self.assertEqual(CHECK['catalog_comparison'](raw, receipt, packages), {
            'lockedPackagesCompared': 2, 'packageNamesInSecurityCatalog': 1,
            'lockedSecurityRowsMatched': 1, 'changes': [],
        })

    def test_invalid_signature_and_catalog_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'DEBIAN_SECURITY_SIGNATURE'):
            CHECK['authenticate'](b'not signed', {}, PIN, NOW, MIN_DATE)
        with self.assertRaisesRegex(ValueError, 'CATALOG_BINDING'):
            CHECK['catalog_comparison'](b'changed', {'indexBytes': 7, 'indexSha256': '0' * 64}, {})

    def test_newer_compiler_or_runtime_package_is_material(self):
        row = {'Package': 'libcompile', **MATERIAL, 'Version': '1:2.0-2'}
        runtime = {'Package': 'runtime-stable', **MATERIAL, 'Version': '1:2.0-3'}
        packages = {'libcompile': {**MATERIAL, 'index': 'security'},
                    'runtime-stable': {**MATERIAL, 'index': 'stable'}}
        result = compare(compressed(row, {'Package': 'libcompile', **MATERIAL}, runtime), packages)
        self.assertEqual([(change['package'], change['reason']) for change in result['changes']],
                         [('libcompile', 'NEWER_SECURITY_VERSION'), ('runtime-stable', 'NEWER_SECURITY_VERSION')])

    def test_same_version_byte_drift_and_missing_security_rows_hold(self):
        pins = {'libcompile': {**MATERIAL, 'index': 'security'}}
        row = {'Package': 'libcompile', **MATERIAL, 'SHA256': 'b' * 64}
        self.assertIn('SAME_VERSION_MATERIAL_CHANGED',
                      [change['reason'] for change in compare(compressed(row), pins)['changes']])
        self.assertEqual(compare(compressed(), pins)['changes'][0]['reason'], 'LOCKED_SECURITY_ROW_UNCONFIRMED')


if __name__ == '__main__':
    unittest.main()
