#!/usr/bin/env python3
"""A2T: non-deployable private DEFAULT-OFF Cloud Run smoke-test proposal.

Reads tracked repository files only; NO auth, HTTP, gcloud, Docker, secret values,
Cloud Run deployment or local resource writes. Output is design evidence only.
Distinct owner approval and security/cost gates required before any hosted action.
"""
from __future__ import annotations
import json
import re
import sys
from pathlib import Path

ROLES = ('mediator', 'gateway', 'backend', 'reader')
SOURCE_REVISION = 'ce36252695a94b06322d087255a8709d953f59b5'
IMAGE_RE = re.compile(r'^asia-south1-docker\.pkg\.dev/oldx-staging/oldx-staging-images/[a-z0-9-]+@sha256:[0-9a-f]{64}$')
ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / 'deployment/four-role/manifest.json'
IMAGES = ROOT / 'deployment/four-role/a2j-four-immutable-images-pinned-proposal.json'
BOOTSTRAP = ROOT / 'functions/staging-marketplace/four-role/bootstrap.mjs'
SERVER = ROOT / 'functions/staging-marketplace/four-role/server.mjs'

class Stop(Exception):
    pass


def need(value, code):
    if not value:
        raise Stop(code)


def assemble(manifest, images, bootstrap, server):
    """Pure fail-closed source-only validation; returns NOT DEPLOYABLE proposal."""
    need(manifest.get('schema') == 'oldx.h2ah.four-role-source-plan.v1'
         and manifest.get('executionAllowed') is False, 'MANIFEST_NOT_FROZEN_OFF')
    need(images.get('schema') == 'oldx.a2j.four-corrected-source-child-oci-artifacts-pinned.v1'
         and images.get('executionAllowed') is False
         and images.get('production') is False
         and images.get('markerState') == 'A2J_PUBLICATION_SUCCESS_CONSUMED_DO_NOT_REPEAT'
         and images.get('imageBuildSourceRevision') == SOURCE_REVISION
         and images.get('platform') == 'linux/amd64', 'A2J_FROZEN_IMAGES_UNVERIFIED')
    need(manifest.get('project') == images.get('project') == 'oldx-staging'
         and manifest.get('region') == images.get('region') == 'asia-south1',
         'PROJECT_REGION_MISMATCH')
    network = manifest.get('network', {})
    need(network.get('vpc') == 'oldx-c2-staging-private-vpc'
         and network.get('subnet') == 'oldx-c2-staging-asia-south1'
         and network.get('ingress') == 'internal'
         and network.get('vpcEgress') == 'all-traffic'
         and network.get('privateGoogleAccessRequired') is True
         and network.get('publicAccess') is False, 'PRIVATE_NETWORK_GUARD')
    need(tuple(manifest.get('services', {})) == ROLES
         and tuple(images.get('roles', {})) == ROLES, 'FOUR_ROLE_ROSTER_MISMATCH')

    # Exact source ordering matters: OFF must return before any secret read.
    off = "if(env.OLDX_H2AH_ENABLED!=='true')return off();"
    first_read = "read(fixed+'config/runtime.json','utf8')"
    health = "if(req.url==='/healthz'&&req.method==='GET')"
    unbound = "if(!bound()){res.writeHead(503"
    need(off in bootstrap and first_read in bootstrap
         and bootstrap.index(off) < bootstrap.index(first_read)
         and health in server and unbound in server
         and "'OFF'" in server, 'OFF_STARTUP_SOURCE_GUARD_CHANGED')

    proposals = []
    count_deferred = 0
    for role in ROLES:
        configured = manifest['services'][role]
        published = images['roles'][role]
        runtime = configured.get('runtime', {})
        tmpl = configured.get('cloudRunServiceTemplate', {})
        spec = tmpl.get('spec', {}).get('template', {}).get('spec', {})
        containers = spec.get('containers', [])
        need(isinstance(containers, list) and len(containers) == 1,
             'CONTAINER_TEMPLATE_SHAPE')
        volumes = spec.get('volumes', [])
        need(isinstance(volumes, list) and len(volumes) in (2, 3),
             'EXPECTED_SECRET_MOUNTS_MISSING')
        count_deferred += len(volumes)
        c = containers[0]
        env = c.get('env', [])
        need(len(env) == 1
             and env[0] == {'name': 'OLDX_H2AH_ENABLED', 'value': 'false'}
             and runtime.get('defaultOff') is True
             and runtime.get('production') is False
             and runtime.get('minInstances') == 0
             and runtime.get('maxInstances') == 1
             and runtime.get('containerConcurrency') == 1
             and runtime.get('port') == 8080
             and runtime.get('startupHealth') == '/healthz',
             'RUNTIME_NOT_SAFE_DEFAULT_OFF')
        need(all(isinstance(v, dict) and isinstance(v.get('secret'), dict)
                 for v in volumes) and len(c.get('volumeMounts', [])) == len(volumes),
             'SECRET_VOLUME_EXPECTATION_MISMATCH')
        image = published.get('image')
        need(isinstance(image, str) and IMAGE_RE.fullmatch(image) is not None
             and image == image.replace('UNKNOWN', '')
             and published.get('serviceAccount') == configured.get('serviceAccount')
             and c.get('image', '').endswith('@sha256:UNKNOWN_NEW_CHILD_IMAGE')
             and published.get('enabled') is False
             and published.get('publicAccess') is False
             and tmpl.get('metadata', {}).get('name') == configured.get('serviceName')
             and spec.get('serviceAccountName') == configured.get('serviceAccount'),
             'IMMUTABLE_IDENTITY_OR_IMAGE_MISMATCH')
        # Deliberately *not* a Cloud Run Service object or manifest: no API version
        # and no deploy command. No secret placeholders copied to output.
        proposals.append({
            'role': role,
            'serviceNameCandidate': configured['serviceName'],
            'serviceAccountCandidate': configured['serviceAccount'],
            'immutableImageCandidate': image,
            'ingressMustBe': 'internal',
            'vpcMustBe': network['vpc'],
            'subnetMustBe': network['subnet'],
            'egressMustBe': 'all-traffic',
            'minimumInstances': 0,
            'maximumInstances': 1,
            'envMustExactlyBe': {'OLDX_H2AH_ENABLED': 'false'},
            'omitSecretVolumesForOFFSmokeOnly': True,
            'deferredMountCount': len(volumes),
            'expectedLocalContract': {'healthz': '200 OFF', 'productEndpoint': '503'},
            'hostedObserved': False,
        })
    need(count_deferred == 9, 'DEFERRED_SECRET_COUNT_MISMATCH')
    need(len({s['immutableImageCandidate'] for s in proposals}) == 4,
         'FOUR_UNIQUE_IMAGES_REQUIRED')
    return {
        'schema': 'oldx.step05.a2t.non-deployable-private-off-smoke-proposal.v1',
        'executionAllowed': False,
        'productionAllowed': False,
        'hostedServiceCreated': False,
        'sourceRevision': SOURCE_REVISION,
        'mode': 'SOURCE_ONLY_PLAN',
        'purpose': 'Future private OFF startup only; no enabled Product, no security/launch waiver',
        'requiresNewOwnerApproval': ['private Cloud Run first deployment and cost scope',
                                     'pre-deployment identity/region/network/permission verification',
                                     'documented security/provenance OFF-only risk disposition'],
        'NOT_CLOSED': ['current builder provenance', '12 distinct HIGH CVE applicability',
                       'numeric secret versions and controller trust', 'actual invoker IAM',
                       'private DNS/egress', 'enabled seller/buyer acceptance'],
        'project': 'oldx-staging', 'region': 'asia-south1',
        'secretMountsDeferredForOFFOnly': count_deferred,
        'services': proposals,
        'note': 'Not an API request or directly applyable service manifest; no resources modified',
    }


def main(argv):
    if argv:
        print('A2T_SOURCE_ONLY_NO_ARGS_REQUIRED')
        return 2
    try:
        manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
        images = json.loads(IMAGES.read_text(encoding='utf-8'))
        proposal = assemble(manifest, images,
                            BOOTSTRAP.read_text(encoding='utf-8'),
                            SERVER.read_text(encoding='utf-8'))
    except (Stop, ValueError, TypeError, KeyError, OSError) as exc:
        print('STOP_A2T_'+(str(exc) if isinstance(exc, Stop) else 'SOURCE_INPUT_INVALID'))
        return 2
    print(json.dumps(proposal, indent=2, sort_keys=True))
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
