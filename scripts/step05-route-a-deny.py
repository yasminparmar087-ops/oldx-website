"""Offline IAM v2 rule templates only. Deliberately unresolved, no deployment adapter."""
import json
from hashlib import sha256
from pathlib import Path

NUMBER = '38472235077'
SA = 'principal://iam.googleapis.com/projects/-/serviceAccounts/'
AGENTS = f'principalSet://cloudresourcemanager.googleapis.com/projects/{NUMBER}/type/ServiceAgent'
ALL = 'principalSet://goog/public:all'
MATRIX = '8652fc06dfbc1ebcff5ee4e77ed7ec03f1ea93908cc57e2c4c59bcb25b2b8926'
PROOF = 'f4e290a2b49f88ff98ef68569564b39a6c831f4afd0e4f9a0e626bc0bca8b52e'
STORAGE = 'storage.googleapis.com/objects.'
RUNTIME = ['backend', 'gateway', 'mediator', 'reader']


def pinned(path, expected):
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError('retained input mismatch')
    return json.loads(raw)


def projection(subjects):
    ids = {role: SA + member.removeprefix('serviceAccount:') for role, member in subjects.items()}
    ids['secondary'] = SA + '<SECONDARY_EMAIL>'
    tags = dict(activation=['oldx-staging-step05-v2-38472235077'],
                fixture=['oldx-staging-step05-fixtures-38472235077'],
                locked=dict(accounts=RUNTIME + ['client', 'secondary'],
                            services=RUNTIME + ['otherGateway']), publisher=['publisher'])
    rules = []

    def add(title, scopes, permissions, targets=None, exceptions=()):
        condition = ' || '.join("resource.matchTagId('tagKeys/<KEY>', 'tagValues/<"
                                + scope.upper() + ">')" for scope in scopes)
        rule = dict(deniedPrincipals=[ALL] if targets is None else [ids[s] for s in targets],
                    deniedPermissions=permissions,
                    denialCondition=dict(title=title, expression=condition))
        if exceptions:
            rule['exceptionPrincipals'] = list(exceptions)
        rules.append(dict(denyRule=rule))

    both = ['activation', 'fixture']
    add('closed verbs', both, [STORAGE + p for p in ('list', 'update', 'delete')], ids)
    add('nonwriters', both, [STORAGE + 'create'], sorted(set(ids)-{'publisher'}))
    for target, readers in [('activation', RUNTIME), ('fixture', ['backend'])]:
        add(target + ' nonreaders', [target], [STORAGE + 'get'], sorted(set(ids)-set(readers)))

    # Frozen interval only. No caller exception for deployment or resume during the freeze.
    accounts = ['locked', 'publisher']
    iam = 'iam.googleapis.com/serviceAccounts.'
    add('freeze attachment signing and policy', accounts,
        [iam + p for p in ('actAs', 'getOpenIdToken', 'implicitDelegation', 'signBlob', 'signJwt', 'setIamPolicy')],
        exceptions=[AGENTS])
    add('no runtime impersonation', ['locked'], [iam+'getAccessToken'], exceptions=[AGENTS])
    add('publisher token only', ['publisher'], [iam+'getAccessToken'],
        exceptions=[AGENTS, '<EXACT_APPROVED_OPERATOR_PRINCIPAL_URI>'])
    add('freeze service selection', ['locked'],
        ['run.googleapis.com/services.'+p for p in ('update', 'setIamPolicy', 'delete')],
        exceptions=[AGENTS])
    return dict(mode='REVIEW_ONLY', executable=False, historicalRun='b7522402129',
                attachmentPoint='cloudresourcemanager.googleapis.com/projects/'+NUMBER,
                kind='denypolicies', projectTagKey='step05-boundary', tagTargets=tags,
                principalAliases=ids, templateRules=rules,
                unresolved=['permanent IDs and authority', 'service agents and selectors',
                            'credential drain', 'replacement run and enforcement'])


def storage_hits(packet, rows):
    """Counterfactual only: assume the indicated bucket tag applies to each authorization."""
    for row in rows:
        who, bucket, _, verb = row['tuple']
        principal = packet['principalAliases'][who]
        token = "'tagValues/<" + bucket.upper() + ">'"
        hit = any(STORAGE + verb in r['deniedPermissions'] and
                  token in r['denialCondition']['expression'] and
                  principal in r['deniedPrincipals'] and principal not in r.get('exceptionPrincipals', [])
                  for r in (item['denyRule'] for item in packet['templateRules']))
        yield row, hit


if __name__ == '__main__':
    import sys
    matrix = pinned(sys.argv[1], MATRIX)
    print(json.dumps(projection(matrix['subjects']), indent=2, sort_keys=True))
