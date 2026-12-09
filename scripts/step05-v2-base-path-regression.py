#!/usr/bin/env python3
"""Check the staged base recipe and optionally run a scratch build on Docker."""

import json
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile


launcher = Path(__file__).resolve().with_name('step05-v2-base-build-once.py')
base = runpy.run_path(str(launcher))
common, _, _, helper, _ = base['load']()
packet, closure = base['artifacts'](common, helper['decode'])
request = base['recipe'](packet, {'sourceRevision': 'a' * 40, 'attempt': 'b' * 16,
                                  'nodeSource': closure['node']['sourcePath']})


def offline():
    stage, build = (step['script'] for step in request['steps'])
    assert request['options']['volumes'] == [{'name': 'v2-base-proof', 'path': '/v2-base'}]
    assert 'cd /workspace\n' in stage and 'stage-inputs.mjs /v2-base/context ' in stage
    assert 'cd /workspace\n' in build and '-f /v2-base/context/Dockerfile' in build
    assert 'source.revision=' + 'a' * 40 + ' /v2-base/context\n' in build
    assert 'docker image inspect --format \'{{.Id}}\'' in build
    assert '--input-type=module - v24.24.0 < deployment/four-role/v2-custom-base-smoke.mjs' in build
    for script in (stage, build):
        subprocess.run(['bash', '-n'], input=script, text=True, check=True)

    assets = base['ASSETS']
    dockerfile = (assets / 'Dockerfile.v2-custom-base').read_text()
    assert 'COPY v2-custom-base-closure.json v2-custom-base-assemble.mjs /recipe/' in dockerfile
    assert 'COPY inputs/ /inputs/' in dockerfile
    assert 'COPY --from=unpack /builder/ /' in dockerfile
    assert 'COPY --from=unpack /runtime/ /' in dockerfile
    assert 'COPY --from=compile /result/node /nodejs/bin/node' in dockerfile
    unpack, compile_node = [
        json.loads(line.removeprefix('RUN --network=none '))
        for line in dockerfile.splitlines() if line.startswith('RUN ')
    ]
    assert unpack[-3:] == ['/inputs', '/builder', '/runtime']
    assert compile_node[:2] == ['/bin/sh', '-ec']
    for library in ('libssl.so.3', 'libcrypto.so.3', 'libzstd.so.1'):
        assert f"grep -Fq '[{library}]'" in compile_node[2]

    guards = build.split('export DOCKER_BUILDKIT=1', 1)[0]
    with tempfile.TemporaryDirectory(prefix='oldx-base-path-') as directory:
        root = Path(directory)
        context = root / 'volume/context'
        workspace = root / 'workspace'
        (context / 'inputs').mkdir(parents=True)
        smoke = workspace / 'deployment/four-role/v2-custom-base-smoke.mjs'
        smoke.parent.mkdir(parents=True)
        shutil.copyfile(assets / smoke.name, smoke)
        (context / 'materials.json').write_text('{}\n')
        for original, staged in (('Dockerfile.v2-custom-base', 'Dockerfile'),
                                 ('v2-custom-base-assemble.mjs', 'v2-custom-base-assemble.mjs'),
                                 ('v2-custom-base-closure.json', 'v2-custom-base-closure.json')):
            shutil.copyfile(assets / original, context / staged)
        guards = guards.replace('/workspace', str(workspace)).replace('/v2-base/context', str(context))
        def check_guards():
            return subprocess.run(['bash'], input=guards, text=True, capture_output=True).returncode
        assert check_guards() == 0
        (context / 'Dockerfile').write_text('FROM scratch\n')
        assert check_guards() != 0
        (context / 'Dockerfile').unlink()
        assert check_guards() != 0
    print('BASE_RECIPE_CONTEXT_GUARDS_COPY_COMPILE_AND_SMOKE_WIRING_PASS', flush=True)


def docker_regression():
    with tempfile.TemporaryDirectory(prefix='oldx-docker-path-') as directory:
        root = Path(directory)
        volume = root / 'volume'
        context = volume / 'context'
        workspace = root / 'workspace'
        (context / 'inputs').mkdir(parents=True)
        workspace.mkdir()
        expected = {'v2-custom-base-closure.json': b'{}\n',
                    'v2-custom-base-assemble.mjs': b'export {};\n',
                    'inputs/proof': secrets.token_hex(16).encode() + b'\n'}
        for relative, content in expected.items():
            (context / relative).write_bytes(content)
        (context / 'Dockerfile').write_text(
            'FROM scratch\nCOPY v2-custom-base-closure.json v2-custom-base-assemble.mjs /recipe/\n'
            'COPY inputs/ /inputs/\n')
        argv = packet['build']['buildArgv']
        tag_index = argv.index('-t')
        args = argv[1:tag_index] + ['--output=type=local,dest=/v2-base/result', argv[-1]]
        subprocess.run([
            'docker', '--host', 'unix:///var/run/docker.sock', 'run', '--rm', '--network=none',
            '--env', 'DOCKER_BUILDKIT=1', '--env', 'DOCKER_HOST=unix:///var/run/docker.sock',
            '--workdir', '/workspace', '--volume', f'{workspace}:/workspace',
            '--volume', f'{volume}:/v2-base',
            '--volume', '/var/run/docker.sock:/var/run/docker.sock',
            '--entrypoint', 'docker', packet['build']['workerImage'], *args,
        ], check=True, timeout=180)
        for relative, content in expected.items():
            result = relative if relative.startswith('inputs/') else f'recipe/{relative}'
            assert (volume / 'result' / result).read_bytes() == content
    print('ACTUAL_PINNED_DOCKER_WORKER_ABSOLUTE_PATH_AND_COPY_PASS')


if sys.argv[1:] not in ([], ['--docker']):
    raise SystemExit('usage: step05-v2-base-path-regression.py [--docker]')
offline()
if sys.argv[1:]:
    docker_regression()
