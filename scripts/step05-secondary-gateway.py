"""Route A offline projection on private normalized facts. Never issues admission."""
import re
from copy import deepcopy

PARENT = 'projects/oldx-staging/locations/asia-south1/services/'
DOMAIN = '@oldx-staging.iam.gserviceaccount.com'
SHARED = 'oldx-c2-private-gateway' + DOMAIN
SHARED_UID = '107238619872767759560'
PROTECTED = {'oldx-c2-' + role + '-h2ah' for role in ('gateway', 'reader', 'kms-reader', 'backend', 'mediator')}
LATEST = [{'type': 'TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST', 'percent': 100}]


def require(value):
    if not value:
        raise ValueError('SECONDARY_GATEWAY_UNBOUND')


def projection(before, approved, identity, roster):
    """approved = independently pinned (service name, UID, ETag, old revision, image).
    roster maps the 13 retained emails to independently authenticated numeric UIDs.
    The input is a projection, never a service update body.
    """
    name, uid, etag, old, image = approved
    require(name.startswith(PARENT) and name[len(PARENT):] not in PROTECTED)
    service = name[len(PARENT):]
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,47}[a-z0-9]', service))
    require(uid and etag and old.startswith(service + '-') and
            re.fullmatch(r'[^@\s]+@sha256:[0-9a-f]{64}', image))
    require((before['name'], before['uid'], before['etag']) == (name, uid, etag))
    require(before['traffic'] == LATEST and before['active'] == old and before['latest'] == old)
    require(before['revisions'] == {old: SHARED} and before['tags'] == [])
    template = before['template']
    require(template['serviceAccount'] == SHARED and not template.get('revision'))
    require(len(template['containers']) == 1 and template['containers'][0]['image'] == image)
    require(len(roster) == len(set(roster.values())) == 13 and roster.get(SHARED) == SHARED_UID)
    require(all(re.fullmatch('[0-9]{21}', value) for value in roster.values()))
    email, account_uid = identity
    require(email.endswith(DOMAIN) and re.fullmatch('[a-z][a-z0-9-]{4,28}[a-z0-9]', email[:-len(DOMAIN)]))
    require(email not in roster and account_uid not in roster.values() and re.fullmatch('[0-9]{21}', account_uid))
    candidate = deepcopy(template)
    candidate['serviceAccount'] = email
    return dict(mode='REVIEW_ONLY', executable=False, name=name, serviceUid=uid, beforeEtag=etag,
                template=candidate, accountUid=account_uid, oldRevision=old,
                historicalExposure='UNRESOLVED', effectiveIsolation='UNPROVEN')


def routing_diff(plan, settled):
    """Check only observed routing, including retained zero-share revisions.
    A quiet old revision still needs independent restart and credential exclusion.
    """
    require(plan['mode'] == 'REVIEW_ONLY' and plan['executable'] is False)
    require(settled['name'] == plan['name'] and settled['uid'] == plan['serviceUid'] and settled['etag']
            and settled['etag'] != plan['beforeEtag'])
    require(settled['template'] == plan['template'] and settled['traffic'] == LATEST
            and settled['tags'] == [])
    old, new = plan['oldRevision'], settled['active']
    require(new.startswith(plan['name'][len(PARENT):] + '-') and new == settled['latest'] and new != old and
            settled['revisions'] == {old: SHARED, new: plan['template']['serviceAccount']})
    return dict(activeIdentityChanged=True, historicalExposure='UNRESOLVED',
                effectiveIsolation='UNPROVEN', executable=False)
