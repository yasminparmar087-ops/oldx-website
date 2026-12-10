"""Focused offline regressions for the final base launcher's freshness gate."""

from contextlib import redirect_stderr
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).with_name('step05-v2-base-final-once.py')
ROOT = SCRIPT.resolve().parents[1]
MOMENT = datetime(2026, 12, 10, 10, 15, tzinfo=timezone.utc)
COMMENT_ID = '7999999999'


class FinalBaseFreshnessTest(unittest.TestCase):
    def setUp(self):
        self.launcher = runpy.run_path(str(SCRIPT))
        self.main = self.launcher['main']
        base, common, a3v, scope, helper, files, closure, request, raw = self.launcher['exact_request']()
        self.raw = raw
        self.args = ['--reviewed-sha256=' + self.launcher['sha'](SCRIPT.read_bytes()),
                     '--approval-comment=' + COMMENT_ID]
        admission = self.launcher['pinned']('step05-v2-base-final-admission.py', self.launcher['ADMISSION_SHA'])
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.marker = Path(work) / ('oldx-step05-v2-base-final-' + self.launcher['ATTEMPT'])
        release_index = [{'version': 'v24.24.0', 'date': '2026-12-07', 'security': True}]
        manifest = b'pinned manifest fixture'
        advice = b'v24.24.0 security release'
        article = b'<h2><a>2026-12-09, Version 24.24.0 (LTS)</a></h2>'
        self.responses = {
            base['ADVISORY']: b'<main id="main">' + advice + b'</main>',
            '/en/blog/release/v24.24.0': b'<main id="main">' + article + b'</main>',
            '/dist/index.json': json.dumps(release_index).encode(),
            '/dist/v24.24.0/SHASUMS256.txt.asc': manifest,
        }
        self.public = Mock()
        self.public.raw.side_effect = lambda method, host, path, **kw: (200, self.responses[path])
        packet = (ROOT / 'docs/BAJUTO_STEP05_FINAL_MANAGED_BASE_APPROVAL_2026-12-10.md').read_text()
        text = packet.split('```text\n')[1].split('\n```')[0]
        text = text.replace('approvedAt=YYYY-MM-DDTHH:MM:SSZ', 'approvedAt=2026-12-10T10:10:00Z')
        text = text.replace('expiresAt=YYYY-MM-DDTHH:MM:SSZ', 'expiresAt=2026-12-10T10:25:00Z')
        self.public.json.return_value = (200, {
            'id': int(COMMENT_ID), 'issue_url': 'https://api.github.com' + base['GIT_API'] + '/issues/17',
            'user': {'login': 'yasminparmar087-ops'}, 'body': text,
        })
        self.claim = Mock(side_effect=ValueError('MOCK_STOP_BEFORE_CLAIM'))
        self.token = Mock(return_value='mock-token')
        fake_api = Mock()
        self.authority = Mock(return_value=[])
        self.old_journal = Mock()
        second_journal = Mock()
        debian_security = Mock(return_value={'validUntil': '2026-12-17T09:44:06+00:00'})
        self.debian_security = debian_security
        sha = self.launcher['sha']
        closure['node']['checksumManifestSha256'] = sha(manifest)
        self.enterContext(patch.dict(admission['node_security'].__globals__, {
            'ADVISORY_MAIN_SHA': sha(advice), 'RELEASE_MAIN_SHA': sha(article),
        }))
        self.enterContext(patch.dict(common['fresh'].__globals__, {'now': lambda: MOMENT}))
        patched_request = (
            {**base, 'STATE': Path(work)},
            {**common, 'now': lambda: MOMENT, 'journal': self.claim},
            {**a3v, 'HTTP': lambda token: fake_api if token else self.public},
            {'transport': lambda helper, token: Mock()},
            {**helper, 'access_token': self.token}, files, closure, request, raw,
        )
        self.enterContext(patch.dict(self.main.__globals__, {
            'pinned': lambda name, pin: {
                'step05-v2-debian-security-freshness.py': {'fresh': debian_security},
                'step05-v2-base-final-admission.py': {**admission, 'bind_prior': self.old_journal,
                                                    'preflight': self.authority},
            }[name],
            'exact_request': lambda: patched_request,
            'bind_second': second_journal,
        }))
        self.enterContext(patch.object(self.launcher['os'], 'geteuid', return_value=0))
        self.enterContext(patch.object(self.launcher['os'], 'umask'))
        self.fake_api = fake_api

    def run_launcher(self, expected):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(self.main(self.args), 1)
        self.assertIn(expected, stderr.getvalue())
        self.fake_api.json.assert_not_called()

    def test_pinned_request_is_byte_identical(self):
        self.assertEqual(self.raw, (ROOT / 'deployment/four-role/v2-custom-base-final-request.json').read_bytes())

    def test_valid_node_index_reaches_claim_boundary(self):
        self.run_launcher('phase=CLAIM_AND_SUBMIT reason=MOCK_STOP_BEFORE_CLAIM')
        self.assertEqual(self.public.raw.call_args.args[2], '/dist/v24.24.0/SHASUMS256.txt.asc')
        self.debian_security.assert_called_once()
        self.authority.assert_called_once()
        self.claim.assert_called_once()

    def test_invalid_index_stops_before_credentials_or_claim(self):
        self.responses['/dist/index.json'] = b'not JSON'
        self.run_launcher('phase=MATERIAL_FRESHNESS reason=JSONDecodeError')
        self.debian_security.assert_not_called()
        self.token.assert_not_called()
        self.claim.assert_not_called()

    def test_changed_signed_manifest_stops_before_credentials_or_claim(self):
        self.responses['/dist/v24.24.0/SHASUMS256.txt.asc'] = b'changed'
        self.run_launcher('phase=MATERIAL_FRESHNESS reason=NODE_SIGNED_MANIFEST_CHANGED')
        self.token.assert_not_called()
        self.claim.assert_not_called()

    def test_applicable_debian_update_stops_before_credentials_or_claim(self):
        self.debian_security.side_effect = ValueError('DEBIAN_SECURITY_MATERIAL_CHANGED_LINUX_LIBC_DEV')
        self.run_launcher('phase=MATERIAL_FRESHNESS reason=DEBIAN_SECURITY_MATERIAL_CHANGED_LINUX_LIBC_DEV')
        self.token.assert_not_called()
        self.claim.assert_not_called()

    def test_existing_claim_stops_before_reads(self):
        self.marker.mkdir()
        self.run_launcher('phase=LOCAL_BINDINGS reason=ONE_SHOT_ALREADY_CLAIMED')
        self.old_journal.assert_not_called()
        self.public.json.assert_not_called()
        self.claim.assert_not_called()


if __name__ == '__main__':
    unittest.main()
