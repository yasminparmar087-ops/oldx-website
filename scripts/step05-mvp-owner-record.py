"""Owner terminal only. Read-only prerequisites and a private proposal, never a mutation."""
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import shutil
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
                     recoveryFromFirstAttempt=True,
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
        phase(6, start, 0, int((release-start).total_seconds()//60)+300,
              'Restore OFF, remove owned data, reverse temporary grants, verify costs and unlink.',
              'No reactivation. Freeze on drift and escalate to Yasmin.'),
    ]
    return dict(plan='44a6f889ac96fac29fd30a5b470c197fd6142604', source='934fd4044047c417926731fb362c99b6419aadec',
                checkpoint=7667051666, ownerAndRecovery='Yasmin Parmar', independentCustody=False,
                executionAllowed=False, product=False, production=False, evidence=evidence,
                unbound=missing, prepRecoveryDeadline=(start+dt.timedelta(hours=4)).isoformat(),
                phases=phases)


SOURCE = 'asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base'
TRIAL_STOP = dt.datetime(2027, 2, 9, tzinfo=dt.timezone.utc)  # leave a recovery margin
BILLING = 'https://cloudbilling.googleapis.com/v1/billingAccounts/'
CRM = 'https://cloudresourcemanager.googleapis.com/v1/projects/' + PROJECT
LINK = 'billing.resourceAssociations.create'
UNLINK = 'billing.resourceAssociations.delete'
ASSIGN = 'resourcemanager.projects.createBillingAssignment'
REMOVE = 'resourcemanager.projects.deleteBillingAssignment'
BUDGET = ['billing.budgets.' + v for v in ('create', 'get', 'list', 'delete')]
PROJECT_BUDGET = ['resourcemanager.projects.get', 'billing.resourcebudgets.read', 'billing.resourcebudgets.write']


def sdk(path):
    lib = (Path(path).resolve(strict=True) / 'lib')
    require((lib/'gcloud.py').is_file())
    sys.path[:0] = [str(lib/'third_party'), str(lib)]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials import store
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2.credentials import Credentials
    cfg = properties.VALUES
    require(not any(v.Get() for v in (cfg.auth.impersonate_service_account,
                                      cfg.auth.access_token_file, cfg.auth.credential_file_override)))
    require(not cfg.auth.disable_ssl_validation.GetBool() and not cfg.core.log_http.GetBool())
    account = cfg.core.account.Get()
    require(account and '@' in account and not account.endswith('gserviceaccount.com'))
    print('Private active account:', account)
    require(input('Yasmin: same direct Owner as 7667051666? Type YES: ') == 'YES')
    credentials = store.LoadIfEnabled(allow_account_impersonation=False)
    require(isinstance(credentials, Credentials))
    require(getattr(credentials, 'account', '') in ('', None, account))
    session = AuthorizedSession(credentials, max_refresh_attempts=0)
    session.trust_env = False
    return account, session


def collect(session, account_id):
    require(re.fullmatch(r'[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}', account_id))
    receipts = {}

    def check(label, url, permissions=None, head=False):
        # Only the two permission queries use POST. No policy or account update endpoint.
        try:
            params = dict(timeout=25, allow_redirects=False)
            if permissions:
                response = session.post(url + ':testIamPermissions', json={'permissions':permissions}, **params)
            elif head:
                response = session.head(url, headers={'Accept':'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'}, **params)
            else:
                response = session.get(url, **params)
            receipts[label] = {'http':response.status_code}
            if response.status_code != 200:
                return None
            if head:
                value = response.headers.get('Docker-Content-Digest')
            else:
                body = response.json()
                if permissions:
                    value = sorted(set(body.get('permissions', [])) & set(permissions))
                else:
                    value = body.get('name') == 'billingAccounts/' + account_id and body.get('open') is True
            receipts[label]['result'] = value
            return value
        except Exception as err:
            receipts[label] = {'error':type(err).__name__}
            return None

    billing_url = BILLING + account_id
    opened = check('open', billing_url + '?fields=name,open')
    b = check('billingRights', billing_url, [LINK, UNLINK, *BUDGET]) or []
    p = check('projectRights', CRM, [ASSIGN, REMOVE, *PROJECT_BUDGET]) or []
    base = check('baseHead', 'https://asia-south1-docker.pkg.dev/v2/' +
                 SOURCE.split('/',1)[1] + '/manifests/' + BASE, head=True)
    receipts['decision'] = dict(open=opened is True, link=LINK in b and ASSIGN in p,
                                unlink=UNLINK in b or REMOVE in p,
                                budget=set(BUDGET) <= set(b) or set(PROJECT_BUDGET) <= set(p),
                                base=base == BASE)
    return receipts


def prepare(start, release, account_id, account, confirmation, checks, copy_tool):
    require(release + dt.timedelta(hours=5) < TRIAL_STOP)
    facts = checks['decision']
    evidence = dict.fromkeys(PREREQUISITES)
    evidence['owner'] = digest([account, 7667051666])
    if confirmation:
        evidence['recovery'] = digest([account, 'owner-attested tested recovery and coverage', start.isoformat(), release.isoformat()])
    if all(facts[k] for k in ('open','link','unlink','budget')):
        evidence['billing'] = digest([account_id, checks['billingRights'], checks['projectRights'], checks['open']])
    if facts['base']:
        evidence['base'] = digest([SOURCE, BASE, checks['baseHead'], copy_tool])
    # Technical feasibility only. No claim of runner availability or IAM acceptance.
    runner = dict(mode='conditional-single-job', region='asia-south1', tasks=1, retries=0,
                  timeout=1200, cpu=1, memory='512Mi', egress='all-traffic', privateGoogleAccess=True,
                  account='oldx-step05-v2-client@'+PROJECT+'.iam.gserviceaccount.com',
                  audience='https://oldx-c2-mediator-h2ah-'+NUMBER+'.asia-south1.run.app',
                  assertion='urn:oldx:h2ah:private-rehearsal:client:<canonical-config-sha256>',
                  approval=7667158763, actualRunnerVerified=False)
    evidence['runner'] = digest(runner)
    if confirmation:
        evidence['isolation'] = digest([7667051666, account, 'no out-of-band use or delegated control reported'])
    record = make_record(start, release, account_id, evidence)
    endpoint = 'https://cloudbilling.googleapis.com/v1/projects/' + PROJECT + '/billingInfo'
    def assignment(name):
        return dict(method='PUT', url=endpoint, body=dict(billingAccountName=name))
    link = 'billingAccounts/' + account_id
    proposal = dict(forward=assignment(link), inverse=assignment(''),
                    before='unlinked and disabled', inverseOnlyIfAttemptOwned=link,
                    paidUpgrade=False, requireVerifiedAlertsBeforePhase2=True)
    record.update(linkProposal=proposal, linkPairSha256=digest(proposal),
                  evidenceLevel=dict(owner='retained plus operator confirmation', recovery='attested',
                                     isolation='initial only', runner='design only',
                                     billing='account and permission checks', base='source HEAD only'),
                  operationalConsent=False, trial=dict(ownerReportedINR=28326, expiry='2027-02-10',
                  paidUpgrade=False), runnerDesign=runner, operator=account, checks=checks,
                  transferTool=copy_tool, ownerAttestation=confirmation, priorPlan='9d9d77e',
                  phase1Review='INCOMPLETE' if record['unbound'] else 'READY_FOR_PRIVATE_REVIEW',
                  deferred=['phase 2: verify actual service agents and default grants before continuing',
                            'phase 3: verify network and custody, no population',
                            'phase 4: destination digest, runner image and effective routes under actual identities',
                            'phase 5: signed hosted receipts and actual denials'])
    return record


def main():
    require(sys.stdin.isatty() and sys.stdout.isatty() and len(sys.argv) == 2)
    now = dt.datetime.now(dt.timezone.utc)
    start = (now + dt.timedelta(hours=3)).replace(minute=0, second=0, microsecond=0)
    release = start + dt.timedelta(days=5)
    require(release + dt.timedelta(hours=5) < TRIAL_STOP)
    print('Proposed UTC only:', start.isoformat(), release.isoformat())
    account, session = sdk(sys.argv[1])
    account_id = getpass.getpass('Verified Free Trial billing ID only (hidden, not a token): ').strip().upper()
    print('Confirm this is the verified non-upgraded trial, tested recovery covers both windows from first attempt,')
    print('and no other project use, grants or delegated access since the initial receipt.')
    confirmed = input('Type YES to attest, otherwise leave blank for HOLD: ') == 'YES'
    require(confirmed)
    tool = shutil.which('gcrane')
    tool_hash = hashlib.sha256(Path(tool).read_bytes()).hexdigest() if tool else None
    checks = collect(session, account_id)
    record = prepare(start, release, account_id, account, confirmed, checks, tool_hash)
    record['nonce'] = secrets.token_hex(16)
    record['preparedAt'] = now.isoformat()
    record['inputs'] = {p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest()
                        for p in ('docs/SECURITY_MVP.md','scripts/step05-mvp.mjs','scripts/step05-mvp-owner-record.py')}
    directory = Path(tempfile.mkdtemp(prefix='step05-review-', dir=Path.home()))
    path = directory/'owner.json'
    with path.open('x', encoding='utf-8') as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.flush()
        os.fsync(output.fileno())
    print('PRIVATE FILE (keep local)', path)
    print('REVIEW_ONLY', hashlib.sha256(path.read_bytes()).hexdigest(), record['phase1Review'],
          'start', start.isoformat(), 'checks', checks['decision'], 'copyToolPresent', bool(tool),
          'status', {k:v.get('http',v.get('error')) for k,v in checks.items() if k != 'decision'},
          'pending', record['unbound'], 'NO_OPERATIONAL_CONSENT')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        sys.exit('HOLD: ' + type(error).__name__ + ' in private preparation; no mutation. Do not retry blindly.')
