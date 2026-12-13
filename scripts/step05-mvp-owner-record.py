"""Prepare a private review record. No provider calls, account changes or execution mode."""
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

PROJECT = 'bajuto-step05-synth'
NUMBER = '888378486197'
BASE = 'sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3'
ROOT = Path(__file__).resolve().parents[1]
PREREQUISITES = {
    'owner': 'Authenticated Yasmin account matched to retained sole Owner',
    'recovery': 'Recovery tested and available throughout both windows',
    'billing': 'Existing account eligible, link/unlink permissions and alerts available',
    'base': 'Verified base available to approved transfer operator without legacy grants',
    'runner': 'Private runner, issuer and denial-probe method reviewed',
    'isolation': 'Target-only data and effective selector authority reviewed',
}


def require(ok):
    if not ok:
        raise ValueError('INVALID_OR_MISSING_PRIVATE_BINDING')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def make_record(start, release, billing_ref, evidence):
    require(billing_ref is None or re.fullmatch(r'[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}', billing_ref))
    require(set(evidence) == set(PREREQUISITES))
    for value in evidence.values():
        require(value is None or re.fullmatch('[a-f0-9]{64}', value) and len(set(value)) > 1)
    require(start.tzinfo == release.tzinfo == dt.timezone.utc)
    require(release >= start + dt.timedelta(hours=4))
    missing = [k for k, v in evidence.items() if v is None]
    if billing_ref is None:
        missing.append('billingAccount')
    accounts = ['oldx-c2-web-mediator', 'oldx-c2-private-gateway', 'oldx-c2-product-backend',
                'oldx-c2-kms-reader', 'oldx-step05-v2-client', 'oldx-step05-v2-publisher']
    # Calendar windows are proposals only. No automatic carry-over after a missed deadline.
    def phase(n, anchor, minutes, end, forward, inverse):
        utc = lambda m: (anchor + dt.timedelta(minutes=m)).isoformat()
        scope = dict(phase=n, project=PROJECT, number=NUMBER, start=utc(minutes),
                     endExclusive=utc(end), forward=forward, inverse=inverse)
        return dict(scope=scope, scopeSha256=digest(scope), requestSha256=None,
                    inverseSha256=None, beforeReceipt=None, ownerConsent=None,
                    afterReceipt=None, rollbackReceipt=None, state='UNAUTHORIZED')

    phases = [
        phase(1, start, 0, 30,
              dict(linkExistingBilling=billing_ref, alertUsd=[6, 12], ceilingUsd=15, cleanupReserveUsd=3),
              'After settlement remove attempt alerts and unlink the same account. Never delete project.'),
        phase(2, start, 30, 90,
              dict(missingOnly=[s+'.googleapis.com' for s in
                   ['cloudresourcemanager','iam','compute','run','identitytoolkit','firestore',
                    'secretmanager','cloudkms']], keylessAccounts=accounts, roleGrants=[]),
              'Record service defaults. Remove only approved attempt-owned unused identities and API deltas after dependencies.'),
        phase(3, start, 90, 180,
              dict(region='asia-south1', vpc='oldx-c2-staging-private-vpc',
                   subnet='oldx-c2-staging-asia-south1', proposedCidr='10.46.0.0/26',
                   privateGoogleAccess=True, defaultPublicAccess=False,
                   emptyBuckets=[PROJECT+'-step05-'+k+'-'+NUMBER for k in ('v2','fixtures')],
                   uniformAccess=True, publicAccessPrevention='enforced',
                   emptySecrets=['oldx-step05-v2-'+s for s in ('config','trust','cursor')],
                   database='(default)', mode='FIRESTORE_NATIVE', auth='initializeAuth, no users',
                   kms='oldx-c2-h2-signing/oldx-c2-attestation-rs256/cryptoKeyVersions/1',
                   algorithm='RSA_SIGN_PKCS1_2048_SHA256', protection='SOFTWARE', sign=False),
              'Quarantine persistent Auth/database/KMS resources. Reverse only approved empty resources with recorded ownership.'),
        phase(4, release, 0, 180,
              dict(missingOnly=['artifactregistry.googleapis.com','cloudbuild.googleapis.com'],
                   builder='bajuto-step05-build', repository=PROJECT+'-images', base=BASE,
                   builds=1, machine='E2_STANDARD_2', maxBuildMinutes=80, roleCount=4,
                   rollout='OFF baseline 100%, private candidates 0%'),
              'Cancel pending work, preserve evidence, restore OFF pins and withdraw attempt access.'),
        phase(5, release, 180, 200,
              dict(actors=2, products=1, photos=1, maxRequests=20, maxSignAttempts=6,
                   maxStatusReads=24, storagePositive=7, storageNegative=7),
              'Stop new dispatch immediately, settle journal, invoke phase 6.'),
        phase(6, release, 200, 300,
              'Restore OFF, remove owned data, reverse temporary grants, verify costs and unlink.',
              'No reactivation. Freeze on drift and escalate to Yasmin.'),
    ]
    return dict(plan='44a6f889ac96fac29fd30a5b470c197fd6142604', source='934fd4044047c417926731fb362c99b6419aadec',
                checkpoint=7667051666, ownerAndRecovery='Yasmin Parmar', independentCustody=False,
                executionAllowed=False, product=False, production=False, evidence=evidence,
                unbound=missing, prepRecoveryDeadline=(start+dt.timedelta(hours=4)).isoformat(),
                phases=phases)


def main():
    require(sys.stdin.isatty() and sys.stdout.isatty())
    def window(label):
        return dt.datetime.strptime(input(label+' UTC YYYY-MM-DD HH:MM: '),
                                    '%Y-%m-%d %H:%M').replace(tzinfo=dt.timezone.utc)
    start, release = window('Preparation'), window('Release')
    require(start > dt.datetime.now(dt.timezone.utc))
    account = getpass.getpass('Private billing ID or blank if pending (no credentials): ').strip().upper() or None
    evidence = {k: getpass.getpass(label+' — evidence SHA256 or blank if pending: ').strip() or None
                for k, label in PREREQUISITES.items()}
    record = make_record(start, release, account, evidence)
    record['nonce'] = secrets.token_hex(16)
    record['inputs'] = {p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest()
                        for p in ('docs/SECURITY_MVP.md','scripts/step05-mvp.mjs','scripts/step05-mvp-owner-record.py')}
    directory = Path(tempfile.mkdtemp(prefix='step05-review-', dir=Path.home()))
    path = directory/'owner.json'
    with path.open('x', encoding='utf-8') as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.flush()
        os.fsync(output.fileno())
    print('PRIVATE FILE (keep local)', path)
    print('REVIEW_ONLY', hashlib.sha256(path.read_bytes()).hexdigest(),
          'pending evidence', ','.join(record['unbound']) or 'requires authentication',
          'NO_OPERATIONAL_CONSENT')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (ValueError, EOFError, KeyboardInterrupt, OSError):
        sys.exit('HOLD: owner input or private output unavailable. No Cloud action.')
