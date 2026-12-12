"""Owner-only offline projection. No provider, credentials, policy changes or admission."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SUMMARY = '2cd94f421a54a31fe618d8a3c646ae2928976c61869eadec9c98f99436941d77'
REVIEW = '0d178c54efaa1ccc3dd891e9d0131ae8ee46ebc2aad6f3cba2c8f9ddd6a05358'
ROSTER = 'b809585433dcdefe85609ff34032a34edf399b824124727fcbcf86312ac7716c'
LABELS = 'defaultCompute sdk reader alternateMediator gateway backend mediator invoker customReader build16 earlierGateway client publisher'.split()
OLD = {'reader': ('oldx-c2-kms-reader-h2ah', '00001-trc'),
       'backend': ('oldx-c2-backend-h2ah', '00001-gv4'),
       'gateway': ('oldx-c2-gateway-h2ah', 'a3v-20261205'),
       'mediator': ('oldx-c2-mediator-h2ah', '00001-cp7')}


def require(ok):
    if not ok:
        raise ValueError()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hashes(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if 'sha256' in key.lower() and isinstance(value, str):
                yield value
            yield from hashes(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from hashes(item)


def project(assets):
    def records(kind):
        return [a['resource']['data'] for a in assets if a['assetType'] == kind]

    accounts = records('iam.googleapis.com/ServiceAccount')
    names = sorted(a['email'] for a in accounts)
    require(len(names) == len(set(names)) == 13 and digest('\n'.join(names).encode()) == ROSTER)
    labels = dict(zip(names, LABELS))
    for a in accounts:
        labels[a['uniqueId']] = labels[a['email']]
    require(len(labels) == 26)
    keys = Counter(labels[k['name'].split('/serviceAccounts/')[1].split('/')[0]]
                   for k in records('iam.googleapis.com/ServiceAccountKey'))
    require(len(keys) == sum(keys.values()) == 12)
    services = records('run.googleapis.com/Service')
    revisions = records('run.googleapis.com/Revision')
    require(len(services) == 6 and len(revisions) == 17)
    by_name = {r['metadata']['name']: r for r in revisions}
    require(len(by_name) == 17)
    expected = {service: role for role, (service, _) in OLD.items()}
    result = []
    seen = set()
    for s in services:
        name = s['metadata']['name']
        role = expected.get(name, 'other')
        template = labels[s['spec']['template']['spec']['serviceAccountName']]
        children = {n: labels[r['spec']['serviceAccountName']] for n, r in by_name.items()
                    if r['metadata']['labels'].get('serving.knative.dev/service') == name}
        require(not seen.intersection(children))
        seen.update(children)
        row = dict(service=role, template=template, revisions=Counter(children.values()))
        for section in ('spec', 'status'):
            targets = s.get(section, {}).get('traffic', [])
            def describe(t):
                rev = t.get('revisionName')
                old = role in OLD and rev == name + '-' + OLD[role][1]
                return dict(identity=children.get(rev, 'unresolved'), oldPin=old,
                            percent=t.get('percent'), latest=bool(t.get('latestRevision')),
                            tagged=bool(t.get('tag')))
            row[section] = [describe(t) for t in targets]
            require(all(t['percent'] is None or type(t['percent']) is int for t in row[section]))
        result.append(row)
    require(len(seen) == 17 and Counter(x['service'] for x in result) == Counter([*OLD, 'other', 'other']))
    return dict(rosterEmailsMatched=13, noReturnedKey=sorted(set(LABELS)-keys.keys()),
                services=result, execution='HOLD', eligibility='UNPROVEN')


if __name__ == '__main__':
    try:
        summary, review, raw = [Path(p).read_bytes() for p in sys.argv[1:]]
        require(digest(summary) == SUMMARY and digest(review) == REVIEW)
        require(digest(raw) in set(hashes(json.loads(summary))))
        response = json.loads(raw)
        require(len(response['assets']) == 50 and not response.get('nextPageToken'))
        print(json.dumps(project(response['assets']), sort_keys=True))
    except Exception:
        sys.exit('HOLD: retained input hash, linkage, roster or resource shape unresolved')
