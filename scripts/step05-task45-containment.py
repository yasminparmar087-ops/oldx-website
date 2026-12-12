"""Offline field-diff planner only. No file, credential, network or execution adapter."""
from copy import deepcopy


def require(ok):
    if not ok:
        raise ValueError("unbound containment input")


def intent(role, baseline, live, approved, *, inverse=False, after=None):
    """Use private, externally authenticated Run v2 snapshots. Never infers authorization.

    approved maps both nonprotected role labels to exact (name, uid, baseline etag).
    after is the separately authenticated, settled receipt for this attempt.
    Caller must validate authority, revision ownership, eligibility and drains separately.
    """
    require(role in ('otherGateway', 'customReader') and set(approved) == {'otherGateway', 'customReader'})
    require(len({v[0] for v in approved.values()}) == 2)
    require(len({v[1] for v in approved.values()}) == 2)
    root = 'projects/oldx-staging/locations/asia-south1/services/'
    protected = {'oldx-c2-' + part + '-h2ah' for part in ('backend', 'gateway', 'kms-reader', 'mediator')}
    for name, uid, etag in approved.values():
        require(name.startswith(root) and name[len(root):] not in protected
                and '/' not in name[len(root):] and name != root and uid and etag)
    require(tuple(baseline[k] for k in ('name', 'uid', 'etag')) == approved[role])
    require(all(live[k] == baseline[k] for k in ('name', 'uid', 'template')))
    require(not live.get('reconciling') and not baseline.get('reconciling'))
    require('scaling' in baseline and isinstance(baseline['scaling'], dict))
    account = 'oldx-c2-private-gateway' if role == 'otherGateway' else 'oldx-product-read-staging'
    require(baseline['template']['serviceAccount'] == account + '@oldx-staging.iam.gserviceaccount.com')
    traffic = baseline['traffic']
    main = [t for t in traffic if not t.get('tag')]
    require(len(main) == 1 and main[0]['percent'] == 100)
    fields = {'scaling': {**baseline['scaling'], 'scalingMode': 'MANUAL', 'manualInstanceCount': 0}}
    if role == 'customReader':
        tags = [t for t in traffic if t.get('tag')]
        require(len(traffic) == 3 and len({t['tag'] for t in tags}) == 2)
        require(all(t.get('percent') in (None, 0) for t in tags))
        require(main[0].get('revision') and main[0]['type'] == 'TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION')
        fields['traffic'] = main
    else:
        require(len(traffic) == 1 and main[0]['type'] == 'TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST')
    if inverse:
        require(after and live == after and live['etag'] and live['etag'] != baseline['etag'])
        require(all(live[k] == v for k, v in fields.items()) and live['traffic'] == main)
        fields = {k: baseline[k] for k in fields}
    else:
        require(live == baseline and after is None)
    return deepcopy(dict(mode='REVIEW_ONLY', expectedEtag=live['etag'], uid=live['uid'],
                         name=live['name'], replaceFields=fields))
