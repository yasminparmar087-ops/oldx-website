"""Project the single reversible Task45 reader exclusion on the retained export only."""
import hashlib
import json
from pathlib import Path

EXPORT = Path('/var/tmp/bajuto-task44-controller-review-dhzp67s1/review.json')
PIN = '043dff3ab04a7edd618e41b5844491f2c1a0c229c1281032f44b07afd50db475'
ROW = '8b2aa7d6256bc230286a5a31f28c3c81b2a267e1560d57a019ee6e2de8bc9a2f'
BEFORE = '8480b3571ec45c6cd896f1fc78c1e609146ffedf58a54ef2c20967642dd635bc'
AFTER = 'd07e775bc14cf5130e687653a7576f6fe50b82d1f772fde563228d4c08620540'


def require(ok):
    if not ok:
        raise ValueError('READER_DELTA_UNBOUND')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def roster(rows):
    return sha(('\n'.join(sorted(row['bindingSha256'] for row in rows)) + '\n').encode())


def project(raw):
    require(sha(raw) == PIN)
    receipt = json.loads(raw)
    require(receipt['runId'] == 'b7522402129' and receipt['checkpoint'] == 7651363231)
    rows = receipt['projectPolicy']
    require(len(rows) == 19 and roster(rows) == BEFORE)
    binding = dict(rows[1])
    require(binding.pop('bindingSha256') == ROW)
    require(sha((json.dumps(binding, sort_keys=True, separators=(',', ':')) + '\n').encode()) == ROW)
    remaining = rows[:1] + rows[2:]
    require(roster(remaining) == AFTER)
    return dict(runId=receipt['runId'], approvalScope=7651844815,
                resource='projects/oldx-staging', mode='REVIEW_ONLY', executable=False,
                beforeRoster=BEFORE, afterRoster=AFTER, removeBinding=binding,
                inverse=dict(restoreBindingSha256=ROW, requireRoster=AFTER,
                             resultingRoster=BEFORE, requireAttemptPostWriteEtag=True))


if __name__ == '__main__':
    print(json.dumps(project(EXPORT.read_bytes()), indent=2, sort_keys=True))
