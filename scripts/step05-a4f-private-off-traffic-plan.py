"""Offline A4F guard and request-body planner. No cloud client or executable entry point."""
import re
from urllib.parse import urlsplit

ORDER = ('reader', 'backend', 'gateway', 'mediator')
CALLER = {'reader': 'gateway', 'backend': 'gateway', 'gateway': 'mediator'}
LOCATION = 'projects/oldx-staging/locations/asia-south1/services/'
NUMERIC_LOCATION = 'projects/38472235077/locations/asia-south1/services/'
REGISTRY = 'asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'
# Service and image names differ for Reader.
PINS = {
    'reader': ('oldx-c2-kms-reader-h2ah', 'oldx-c2-kms-reader', '00001-trc',
               'c24812088f162f3843c4593ae063ac29036b8fc9c551229e1cdecf3afecfe9d3'),
    'backend': ('oldx-c2-backend-h2ah', 'oldx-c2-backend-h2ah', '00001-gv4',
                '0ec50fc9510791e1462d190923b6743eeda549df9e7488babf0ddea1ad400ce5'),
    'gateway': ('oldx-c2-gateway-h2ah', 'oldx-c2-gateway-h2ah', 'a3v-20261205',
                '95230eb89ef24fae569116c1dcf73050921f37d4055b5b759444857d797348f5'),
    'mediator': ('oldx-c2-mediator-h2ah', 'oldx-c2-mediator-h2ah', '00001-cp7',
                 '1089bd079d7b835e56f96b22e58f10f3edab47e37060d087e5818d9efa259230'),
}
TAG = 'a4f-off-health'
ALLOCATION = 'TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION'
RECONCILIATION_FIELDS = {'etag', 'generation', 'observedGeneration', 'latestReadyRevision',
                         'terminalCondition', 'traffic', 'trafficStatuses', 'reconciling',
                         'conditions', 'updateTime', 'urls'}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def revisions(role):
    service, _, previous, _ = PINS[role]
    return service + '-' + previous, service + '-a4d-20261205'


def short_revision(name, service):
    for prefix in (LOCATION, NUMERIC_LOCATION):
        root = prefix + service + '/revisions/'
        if isinstance(name, str) and name.startswith(root):
            name = name[len(root):]
            break
    require(isinstance(name, str) and re.fullmatch(re.escape(service) + r'-[a-z0-9-]+', name),
            'REVISION_NAME_SCOPE')
    return name


def ready(conditions):
    return [c.get('state') for c in conditions if c.get('type') == 'Ready'] == ['CONDITION_SUCCEEDED']


def fixed_service(service):
    return {key: value for key, value in service.items() if key not in RECONCILIATION_FIELDS}


def verified_snapshot(role, baseline, current):
    """Baseline contains the independently bound A4E service, IAM and two revision receipts."""
    name, image, _, digest = PINS[role]
    old, candidate = revisions(role)
    service = current['service']
    retained = baseline['service']
    require(service['name'] in (LOCATION + name, NUMERIC_LOCATION + name)
            and service.get('uid') and service.get('etag') and not service.get('deleteTime')
            and fixed_service(service) == fixed_service(retained), 'SERVICE_DRIFT')
    require(service.get('ingress') == 'INGRESS_TRAFFIC_INTERNAL_ONLY'
            and all(service.get(key, False) is False
                    for key in ('invokerIamDisabled', 'defaultUriDisabled', 'iapEnabled')),
            'PRIVATE_INGRESS_OR_INVOKER_DRIFT')
    require(service.get('reconciling', False) is False
            and str(service.get('generation', '0')).isdigit()
            and int(service.get('generation', '0')) > 0
            and str(service['generation']) == str(service.get('observedGeneration'))
            and ready([service.get('terminalCondition', {})])
            and short_revision(service['latestCreatedRevision'], name) == candidate
            and short_revision(service['latestReadyRevision'], name) in (old, candidate),
            'RECONCILIATION_UNKNOWN')
    policy = current['policy']
    require(policy == baseline['policy'] and policy.get('etag')
            and all(member not in ('allUsers', 'allAuthenticatedUsers')
                    for binding in policy.get('bindings', []) for member in binding['members']),
            'IAM_DRIFT')
    template = service['template']
    for key, expected in (('rollback', old), ('candidate', candidate)):
        revision = current[key]
        saved = baseline[key]
        containers = revision['containers']
        require(short_revision(revision['name'], name) == expected
                and revision['name'] == saved['name'] and revision.get('uid')
                and revision['uid'] == saved['uid'] and not revision.get('deleteTime')
                and revision.get('serviceAccount') == saved.get('serviceAccount') == template['serviceAccount']
                and containers == saved['containers'] and len(containers) == 1
                and not revision.get('volumes') and not containers[0].get('volumeMounts')
                and containers[0].get('env') == [{'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}]
                and ready(revision.get('conditions', [])), 'REVISION_OR_OFF_DRIFT')
        if key == 'candidate':
            require(containers[0].get('image') == REGISTRY + image + '@sha256:' + digest,
                    'CANDIDATE_DIGEST_DRIFT')
    require(not template.get('volumes')
            and len(template.get('containers', [])) == 1
            and template['containers'][0].get('image') == REGISTRY + image + '@sha256:' + digest
            and template['containers'][0].get('env') == [{'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}]
            and not template['containers'][0].get('volumeMounts'), 'TEMPLATE_OFF_DRIFT')
    return service


def allocation(revision, percent, tag=''):
    return {'type': ALLOCATION, 'revision': revision, 'percent': percent,
            **({'tag': tag} if tag else {})}


def layouts(role):
    old, candidate = revisions(role)
    return {'old': [allocation(old, 100)],
            'tag': [allocation(old, 100), allocation(candidate, 0, TAG)],
            'promotion': [allocation(candidate, 100)]}


def traffic_key(entries, service):
    require(isinstance(entries, list), 'TRAFFIC_UNKNOWN')
    keys = []
    for entry in entries:
        tag = entry.get('tag', '')
        percent = entry.get('percent', 0 if tag == TAG else None)
        require(entry.get('type') == ALLOCATION and type(percent) is int
                and isinstance(tag, str), 'TRAFFIC_UNKNOWN')
        keys.append((short_revision(entry.get('revision'), service), percent, tag))
    return sorted(keys)


def state(role, service):
    name = PINS[role][0]
    desired = traffic_key(service.get('traffic'), name)
    observed = traffic_key(service.get('trafficStatuses'), name)
    require(desired == observed, 'TRAFFIC_RECONCILIATION_UNKNOWN')
    for label, layout in layouts(role).items():
        if desired == traffic_key(layout, name):
            return label
    raise ValueError('TRAFFIC_OUTSIDE_PLAN')


def plan(role, baseline, current, expected, target):
    """Returns a proposed conditional traffic-only PATCH. 'old' readback is a rollback no-op."""
    require((expected, target) in {('old', 'tag'), ('old', 'promotion'),
                                  ('tag', 'old'), ('promotion', 'old')}, 'TRANSITION_OUT_OF_SCOPE')
    require(target == 'old' or role in CALLER, 'PROBE_CALLER_UNAPPROVED')
    service = verified_snapshot(role, baseline, current)
    require(state(role, baseline['service']) == 'old', 'BASELINE_TRAFFIC')
    observed = state(role, service)
    if target == 'old' and observed == 'old':
        return None
    require(observed == expected, 'TRAFFIC_OUTSIDE_EXPECTED_STATE')
    path = '/v2/' + LOCATION + PINS[role][0]
    return {'method': 'PATCH', 'path': path + '?updateMask=traffic&allowMissing=false',
            'body': {'name': service['name'], 'etag': service['etag'], 'traffic': layouts(role)[target]}}


def initial_preflight(baselines, snapshots):
    """Validate all four before the first proposed change."""
    require(set(baselines) == set(snapshots) == set(ORDER), 'PREFLIGHT_ROLE_SCOPE')
    for role in ORDER:
        baseline = baselines[role]
        require(state(role, baseline['service']) == 'old'
                and state(role, verified_snapshot(role, baseline, snapshots[role])) == 'old',
                'BASELINE_TRAFFIC')


def rollback_order(intent_order, baselines, snapshots, expected):
    """Classify all journaled roles before returning reverse-order rollback targets."""
    require(expected in ('tag', 'promotion') and tuple(intent_order) == ORDER[:len(intent_order)],
            'ROLLBACK_JOURNAL_SCOPE')
    pending = []
    for role in reversed(intent_order):
        if plan(role, baselines[role], snapshots[role], expected, 'old') is not None:
            pending.append(role)
    return tuple(pending)


def probe(role, baseline, current, mode):
    """Defines the fixed request after candidate routing and private authorization are verified."""
    require(mode in ('tag', 'promotion') and role in CALLER, 'PROBE_ROUTE_OR_CALLER_UNAPPROVED')
    service = verified_snapshot(role, baseline, current)
    require(state(role, service) == mode, 'CANDIDATE_ROUTE_UNVERIFIED')
    root = service['uri']
    parts = urlsplit(root)
    require(parts.scheme == 'https' and not any((parts.path, parts.query, parts.fragment))
            and re.fullmatch(r'[a-z0-9-]+\.run\.app', parts.netloc), 'SERVICE_AUDIENCE_SCOPE')
    url = root
    if mode == 'tag':
        expected = 'https://' + TAG + '---' + parts.netloc
        tagged = next(entry for entry in service['trafficStatuses'] if entry.get('tag') == TAG)
        require(tagged.get('uri') == expected, 'TAG_URI_UNVERIFIED')
        url = expected
    return {'method': 'GET', 'url': url + '/health', 'oidcAudience': root, 'callerRole': CALLER[role]}


def off_health(role, status, content_type, body):
    return (type(status) is int and status == 200
            and isinstance(content_type, str) and content_type.split(';', 1)[0].strip().lower() == 'application/json'
            and isinstance(body, dict) and set(body) == {'ok', 'role', 'state', 'productReady'}
            and body['ok'] is True and body['role'] == role and body['state'] == 'OFF'
            and body['productReady'] is False)
