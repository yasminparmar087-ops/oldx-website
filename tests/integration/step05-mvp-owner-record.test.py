"""Offline checks of the new single-record preparation logic only."""
import datetime as dt
import runpy
import unittest
from pathlib import Path

module = runpy.run_path(str(Path(__file__).resolve().parents[2]/'scripts/step05-mvp-owner-record.py'))
make = module['make_record']
start = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)
release = start + dt.timedelta(days=5)
blank = dict.fromkeys(module['PREREQUISITES'])


class Record(unittest.TestCase):
    def test_missing_input_is_never_consent(self):
        record = make(start, release, None, blank)
        self.assertEqual(set(record['unbound']), set(blank) | {'billingAccount'})
        self.assertEqual(len(record['phases']), 6)
        self.assertFalse(record['executionAllowed'])
        for row in record['phases']:
            self.assertIsNone(row['ownerConsent'])
            self.assertIsNone(row['requestSha256'])
            self.assertIsNone(row['inverseSha256'])
            self.assertEqual(row['scopeSha256'], module['digest'](row['scope']))

    def test_limits_and_no_automatic_grants(self):
        receipts = dict.fromkeys(blank, module['digest']('one authenticated private report'))
        record = make(start, release, 'ABCDEF-123456-ABCDEF', receipts)
        self.assertFalse(record['executionAllowed'])
        p = [row['scope'] for row in record['phases']]
        self.assertEqual(p[0]['forward']['ceilingUsd']-p[0]['forward']['cleanupReserveUsd'],12)
        self.assertEqual(p[1]['forward']['roleGrants'],[])
        self.assertEqual(len(set(p[1]['forward']['keylessAccounts'])),6)
        self.assertNotIn('cloudbuild.googleapis.com', p[1]['forward']['missingOnly'])
        self.assertFalse(p[2]['forward']['sign'])
        self.assertEqual(p[4]['endExclusive'],(release+dt.timedelta(minutes=200)).isoformat())
        self.assertEqual(p[4]['endExclusive'],p[5]['start'])
        self.assertEqual(p[4]['forward']['maxRequests'],20)
        self.assertEqual(p[4]['forward']['maxSignAttempts'],6)
        self.assertEqual(p[4]['forward']['maxStatusReads'],24)

    def test_bad_private_inputs_and_overlapping_recovery(self):
        for args in [(start, start, None, blank),(start, release, 'wrong', blank),
                     (start, release, None, {**blank,'owner':'not-a-hash'})]:
            with self.assertRaises(ValueError):
                make(*args)


if __name__ == '__main__':
    unittest.main()
