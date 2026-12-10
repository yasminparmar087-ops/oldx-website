#!/usr/bin/env python3
"""Collect one approved new-image evidence batch from the consumed V2 Build."""
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / 'deployment/four-role'
JOB = '307d4787-218f-48cf-98bc-7ff693b52c44'
REQUEST = '71f90d95348c3a8602ecafc015fadd5c7c269965c21953ed787a170619987434'
BASE = Path('/var/tmp/oldx-final-base-verification-5e85291d27f349c6'
            '/local-digest-custody-recovery-7588355841/runtime-file-set-recovery-7588723435')
JOURNAL = Path('/root/.local/state/oldx-step05-v2-617bd70c5bba-private-off-once')
OUT = JOURNAL / 'new-image-verification-307d4787'
ORDER = ('mediator', 'backend', 'reader', 'gateway')
# Ordered markers in the authenticated Base layer prefix, applied by image_files.
BASE_WHITEOUTS = ('nodejs/.wh..wh..opq',)
RECOVERY = 'whiteout-recovery-7594520112'
ORIGINAL_VERIFIER = '8981ab0e8fee2f35f1f8aa9586f2808b0355a30f64a337a857b095b504dd5f14'
RECOVERY_DIGESTS = dict(zip(ORDER, (
    'sha256:f5eb64df488e4238220f4ab0935e49461223cfa79153239560a8f7fa6b29808d',
    'sha256:3a25e51de5e148308996a3fd215c16361b58638a87e5d6e3f2061737ce72efc4',
    'sha256:4f66f2373e879754b32c149eaf7ac7d6e37a113e8326ace5f36e4518f0842cad',
    'sha256:d879d2f090df76ad6bf4ca910f447c2a991065fb7d1881033f782567a1fca08c',
)))
SIGNED_KEYS = ('SCHEMA','SUBJECT','BUILDER','JOB','MODE','CONFIG','STEPS','OPTIONS',
               'RESOLVED','SOURCE','DEPENDENCIES')
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
LIMIT = 32 * 1024 * 1024
PINS = {
    'step05-v2-four-role-build-once.py': '72cb5b4d51c3936f739201c6ff4f9fff2cee1cdd7cd016a1bce0a26ab603824f',
    'step05-v2-verify-built-base.py': '8f0440baa89e507ac34fc896b98855adbd41cb793e7c9f3e6131802fc3b07616',
    'step05-v2-collect-final-base.py': '1f3b1ea3d796ff91f956eef3158cc932665aba739a1ab40a7845bd5526e55f65',
    'step05-v2-reconcile-final-base.py': '2f2339e2fb2739ba38b73e872a54cd3fdbac3031894533c7489772ff2553bc8d',
    'step05-a4c-four-signed-provenance.py': '82792223d968be490acca486929fe0faca228019c57dad45040ea9ddf023f6ce',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, label):
    if not ok:
        raise ValueError(label)


def encoded(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def terminal_outputs(build, request, signed):
    require(build['id'] == JOB and build['projectId'] == 'oldx-staging'
            and build['status'] == 'SUCCESS' and build['source'] == request['source']
            and build['sourceProvenance']['resolvedGitSource'] == request['source']['gitSource']
            and all(build[k] == request[k] for k in ('serviceAccount', 'images', 'tags', 'timeout', 'queueTtl'))
            and signed['step_ok'](build['steps'], build['steps'], request['steps'])
            and all(step.get('status') == 'SUCCESS' for step in build['steps'])
            and signed['opt_ok'](build['options'], request['options']), 'EXACT_TERMINAL_BUILD')
    rows = build['results']['images']
    outputs = {row['name']: row['digest'] for row in rows}
    require(len(rows) == len(outputs) == len(ORDER) and set(outputs) == set(request['images'])
            and all(isinstance(value,str) and DIGEST.fullmatch(value) for value in outputs.values())
            and len(set(outputs.values())) == len(ORDER), 'FOUR_EXACT_OUTPUTS')
    return outputs


def config_bindings(manifest, config, base_manifest, base_config, role):
    before = base_config['config']
    after = config['config']
    count = len(base_manifest['layers'])
    require(count > 0 and len(manifest['layers']) > count
            and manifest['layers'][:count] == base_manifest['layers']
            and config['rootfs']['diff_ids'][:count] == base_config['rootfs']['diff_ids']
            and len(config['rootfs']['diff_ids']) == len(manifest['layers']), 'BASE_LAYER_PREFIX')
    require(manifest['schemaVersion'] == 2 and 'manifests' not in manifest
            and (config['os'], config['architecture']) == ('linux', 'amd64')
            and after['User'] == '65532:65532' and after['Entrypoint'] == ['/nodejs/bin/node']
            and after['Cmd'] == [f'functions/staging-marketplace/four-role/{role}.mjs']
            and after['WorkingDir'] == '/app' and after['StopSignal'] == 'SIGTERM'
            and set(after['ExposedPorts']) == {'8080/tcp'} and not after.get('Volumes')
            and not after.get('Healthcheck')
            and set(after['Env']) == set(before['Env']) | {'NODE_ENV=production', 'OLDX_H2AH_ENABLED=false'}
            and len(after['Env']) == len(set(after['Env']))
            and after.get('Labels') == before.get('Labels'), 'EXACT_ROLE_RUNTIME_CONFIG')
    return count


def native_inventory(path, count, decode, safe_path, app_files):
    evidence = {}
    with tarfile.open(path, 'r:') as archive:
        with archive.extractfile('manifest.json') as index:
            image, = decode(index.read())
        for name in image['Layers'][count:]:
            with archive.extractfile(name) as raw:
                compressed = raw.read(2) == b'\x1f\x8b'
                raw.seek(0)
                with (gzip.GzipFile(fileobj=raw) if compressed else raw) as layer:
                    with tarfile.open(fileobj=layer, mode='r|') as members:
                        for member in members:
                            path = safe_path(member.name)
                            # Reject role-layer entries outside /app even if their final bytes match
                            # inherited files. Such entries could change metadata or links.
                            require(path.startswith('app/') or (path == 'app' and member.isdir()),
                                    'ROLE_LAYER_PATH_SCOPE')
                            if not member.isfile():
                                continue
                            if path not in app_files:
                                continue
                            with members.extractfile(member) as data:
                                magic = data.read(4)
                                if magic.startswith(b'MZ') or magic in (b'\x7fELF', b'\x00asm', b'\xfe\xed\xfa\xcf',
                                             b'\xcf\xfa\xed\xfe') or re.search(r'\.(?:node|so(?:\.[\w.]+)?|dll|dylib|wasm|a|exe)$', path):
                                    digest = hashlib.sha256(magic)
                                    while chunk := data.read(1024 * 1024):
                                        digest.update(chunk)
                                    if ('sha256', digest.hexdigest()) == app_files[path]:
                                        evidence[path] = {'magic': magic.hex(), 'sha256': digest.hexdigest()}
    return evidence


def collect_role(role, tag, digest, ctx, directory):
    h, p, signed = (ctx[k] for k in ('h', 'p', 'signed'))
    save, decode = h['save'], p['decode']
    sdk, sdk_env = ctx['sdk'], ctx['sdk_env']
    reference = tag.rsplit(':', 1)[0] + '@' + digest
    package, label = tag.rsplit('/', 1)[1].rsplit(':', 1)
    target = '/v1/projects/oldx-staging/locations/asia-south1/repositories/oldx-staging-images'
    status, raw = ctx['api'].get('artifactregistry.googleapis.com', f'{target}/packages/{package}/tags/{label}')
    require(status == 200 and unquote(decode(raw)['version']).endswith(f'/packages/{package}/versions/{digest}'),
            'IMMUTABLE_TAG_DIGEST')
    save(directory/'tag.json', raw)
    relative = '/v2/' + reference.split('/', 1)[1].split('@', 1)[0]
    status, manifest_raw = ctx['api'].get(h['REGISTRY'], relative+'/manifests/'+digest, accept=h['ACCEPT'])
    require(status == 200 and 'sha256:'+sha(manifest_raw) == digest, 'MANIFEST_DIGEST')
    save(directory/'manifest.json', manifest_raw)
    manifest = decode(manifest_raw)
    descriptor = manifest['config']
    require(manifest['mediaType'] in p['MANIFEST_TYPES'] and DIGEST.fullmatch(descriptor['digest']),
            'DIRECT_MANIFEST')
    bundle = h['evidence_call'](sdk+['artifacts','docker','images','describe',reference,'--show-provenance',
                                '--format=json'], sdk_env, directory/'provenance.json', 90)
    statement = p['authenticated_statement'](decode(bundle), ctx['key'])
    checks = signed['signed_checks'](statement, ctx['request'], ctx['build'], p, role)
    config_raw = p['decode'](p['decode_base64'](
        statement['predicate']['buildDefinition']['externalParameters']['buildConfig']))
    internal = statement['predicate']['buildDefinition'].get('internalParameters', {})
    metadata = statement['predicate']['runDetails']['metadata']
    service_account = ctx['request']['serviceAccount']
    require(all(checks.values()) and config_raw['tags'] == ctx['request']['tags']
            and internal == {'systemSubstitutions': {'BUILD_ID': JOB, 'LOCATION': 'asia-south1',
                'PROJECT_NUMBER': '38472235077', 'SERVICE_ACCOUNT': service_account,
                'SERVICE_ACCOUNT_EMAIL': service_account.rsplit('/', 1)[1]}}
            and metadata['startedOn'] == ctx['build']['startTime']
            and metadata['finishedOn'] == ctx['build']['finishTime'], 'SIGNED_RECIPE_SOURCE_OR_SUBJECT')
    save(directory/'signed-checks.json', encoded(checks))

    docker = [h['DOCKER']]
    probe = subprocess.run(docker+['image','inspect',reference], env=ctx['env'], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=15)
    if probe.returncode:
        h['capture'](docker+['pull','--platform=linux/amd64',reference], ctx['pull_env'], 300)
    return inventory_and_scan(role, reference, digest, manifest_raw, ctx, directory)


def inherited_inventory(files, whiteouts, base_files):
    require(all(files.get(path) == entry for path, entry in base_files.items()), 'BASE_FILES_CHANGED')
    # The raw layer descriptors and archive DiffIDs already authenticated this exact prefix.
    require(tuple(whiteouts) == BASE_WHITEOUTS, 'UNEXPECTED_WHITEOUT_SEQUENCE')


def inventory_and_scan(role, reference, digest, manifest_raw, ctx, directory, *, retained_config=None):
    h, p, v, c, reconciler = (ctx[k] for k in ('h','p','v','c','reconciler'))
    save, decode, capture = h['save'], p['decode'], h['capture']
    run, env = ctx['run'], ctx['env']
    docker = [h['DOCKER']]
    manifest = decode(manifest_raw)
    descriptor = manifest['config']
    identity = c['local_image_identity'](decode(capture(docker+['image','inspect',reference], env)),
                                         reference, manifest_raw, decode)
    with tempfile.TemporaryDirectory(prefix='oldx-pinned-scan-', dir='/var/tmp') as temp:
        work = Path(temp)
        user = ctx['user']
        archive = work/'image.tar'
        os.chown(work, 0, user.pw_gid)
        work.chmod(0o710)
        with archive.open('xb') as file:
            result = subprocess.run(docker+['image','save',reference], env=env, stdout=file,
                                    stderr=subprocess.DEVNULL, timeout=300, preexec_fn=h['limit_archive'])
            require(result.returncode == 0, 'DIGEST_ARCHIVE_SAVE')
        require(archive.stat().st_size <= h['ARCHIVE_LIMIT'], 'DIGEST_ARCHIVE_SIZE')
        config_raw, archive_sha = v['archive_custody'](archive, descriptor['digest'][7:], decode)
        require(len(config_raw) == descriptor['size'], 'CONFIG_DESCRIPTOR_SIZE')
        if retained_config is None:
            save(directory/'config.json', config_raw)
        else:
            require(config_raw == retained_config, 'RETAINED_CONFIG_CHANGED')
        count = config_bindings(manifest, decode(config_raw), ctx['base_manifest'], ctx['base_config'], role)
        files, whiteouts = reconciler['image_files'](archive, decode, c['safe_path'])
        base_files = ctx['base_files']
        inherited_inventory(files, whiteouts, base_files)
        app = {path: entry for path, entry in files.items() if path not in base_files}
        require(app and all(path.startswith('app/') for path in app), 'ROLE_FILE_SCOPE')
        base_proof = ctx['base_proof']
        native = native_inventory(archive, count, decode, c['safe_path'], app)
        for path, (kind, value) in app.items():
            if kind == 'symlink':
                target = os.path.normpath(str(Path(path).parent / value))
                require(target.startswith('app/') and not value.startswith('/'), 'ROLE_LINK_ESCAPE')
        context_path = 'app/deployment/four-role/source-provenance.json'
        role_step = next(step for step in ctx['request']['steps'] if step['id'] == 'v2-prepare-'+role)
        context_sha, = re.findall(r"assert.equal\(hash\(bytes\),'([a-f0-9]{64})'\);", role_step['script'])
        require(app.get(context_path) == ('sha256', context_sha), 'PACKAGED_CONTEXT_PIN')
        save(directory/'file-inventory.json', encoded({'inheritedFiles': len(base_files),
                                                        'inheritedWhiteouts': whiteouts, 'added': app,
                                                        'nativeOrWasm': native, 'archiveSha256': archive_sha}))
        os.chown(archive, 0, user.pw_gid)
        archive.chmod(0o440)
        sbom = h['evidence_call'](run+[str(ctx['tools']/'syft'),'scan','--from','docker-archive',str(archive),
                                     '--scope','squashed','-o','syft-json'], ctx['scan_env'], directory/'syft.json', 600)
        require(len(sbom) <= LIMIT, 'SBOM_LIMIT')
        config_id = descriptor['digest'][7:]
        record = {'child':reference,'configSha256':config_id,'archiveSha256':archive_sha,
                  'sourcePath':str(archive),'sbomSha256':sha(sbom)}
        scan_source = v['archive_scan_input'](p, sbom, reference, config_id, record, archive_sha)
        h['verify_sbom'](sbom, scan_source, descriptor['digest'])
        ownership = {row['path'].lstrip('/'): (row['source'], base_files[row['path'].lstrip('/')])
                     for row in base_proof['files']}
        ownership.update({path: ('role-added', entry) for path, entry in app.items()})
        c['reconcile'](files, ownership, decode(sbom))
        corrected, added = v['supplemented_scan_sbom'](p, sbom, {**base_proof,'sbomSha256':sha(sbom)}, ctx['closure'])
        grype_input = work/'sbom.json'
        save(grype_input, corrected)
        os.chown(grype_input, 0, user.pw_gid)
        grype_input.chmod(0o440)
        save(directory/'scanner-custody.json', encoded({**record,'grypeInputSbomSha256':sha(corrected),
                                                       'supplementedDebianPackages':added}))
        save(directory/'grype-input.json', corrected)
        built = ctx['db_identity'][0]
        require(0 <= (datetime.now(timezone.utc)-built).total_seconds() <= 172800, 'GRYPE_DB_EXPIRED')
        grype = h['evidence_call'](run+[str(ctx['tools']/'grype'),'sbom:'+str(grype_input),'-o','json'],
                                 ctx['scan_env'], directory/'grype.json', 600)
        require(len(grype) <= LIMIT and grype_input.read_bytes() == corrected, 'GRYPE_INPUT_OR_LIMIT')
        scan = h['scan_summary'](corrected, grype, scan_source, descriptor['digest'], ctx['db_identity'])
        blockers = []
        if any(scan['severity'].get(level,0) for level in ('Critical','High','Unknown')):
            blockers.append('FINDINGS_REQUIRE_EXACT_DISPOSITION')
        if native:
            blockers.append('ROLE_NATIVE_INVENTORY_REVIEW_REQUIRED')
        return {'digest':digest,'configDigest':descriptor['digest'],'signedProvenance':'PASS',
                'workerDefaultOffSmoke':'PASS','localIdentity':identity,'nativeFiles':len(native),
                'acceptanceBlockers':blockers, **scan}


def approval_body(mechanism):
    return ('APPROVE STEP05 VERIFY FOUR NEW PRIVATE OFF IMAGES\n'
            f'buildId={JOB}\nrequestSha256={REQUEST}\n'
            f'verifierSha256={mechanism}\n'
            'oneExactBuildReadFourDigestEvidenceCollectionsAndScans=true')


def scanner_context(stack, h, decode):
    user = pwd.getpwnam('bajuto-dev')
    run = ['/usr/sbin/runuser','-u',user.pw_name,'--']
    save = h['save']
    tools = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-v2-role-tools-',dir='/var/tmp')))
    os.chown(tools,0,user.pw_gid)
    tools.chmod(0o710)
    for name, pin in (('syft', h['SYFT_SHA']), ('grype', h['GRYPE_SHA'])):
        save(tools/name,h['pinned'](h[name.upper()],pin,128*1024*1024))
        os.chown(tools/name,0,user.pw_gid)
        (tools/name).chmod(0o550)
    scan_env = {'HOME':user.pw_dir,'PATH':'/usr/bin:/bin','LC_ALL':'C',
                'SYFT_CHECK_FOR_APP_UPDATE':'false','SYFT_FILE_METADATA_SELECTION':'all',
                'SYFT_FILE_METADATA_DIGESTS':'sha256','GRYPE_CHECK_FOR_APP_UPDATE':'false',
                'GRYPE_DB_AUTO_UPDATE':'false'}
    capture = h['capture']
    db = decode(capture(run+[str(tools/'grype'),'db','status','-o','json'],scan_env,30))
    now = datetime.now(timezone.utc)
    db_identity = h['db_metadata'](db,now)
    require(db['valid'] is True and (now-db_identity[0]).total_seconds() <= 172800,'GRYPE_DB_HOLD')
    return {'tools':tools,'scan_env':scan_env,'user':user,'run':run,'db':db,'db_identity':db_identity}


def recovery_inputs(context, signed):
    p, request = context['p'], context['request']
    read, decode = p['bounded_read'], p['decode']

    def retained(path, limit=LIMIT):
        return read(OUT/path, limit, private=True)

    require(decode(retained('approval.json')) == {
        'commentId':'7591569521', 'verifierSha256':ORIGINAL_VERIFIER,
        'body':approval_body(ORIGINAL_VERIFIER),
    }, 'RETAINED_VERIFICATION_APPROVAL')
    expected = {role:{'digest':digest,'hold':'BASE_FILES_CHANGED'} for role,digest in RECOVERY_DIGESTS.items()}
    summary = decode(retained('summary.json'))
    require(summary == {'buildId':JOB,'requestSha256':REQUEST,'roles':expected,
                        'technicalReviewRequired':True,'productEnabled':False,'productionEnabled':False},
            'EXACT_WHITEOUT_CHECKPOINT')
    build_raw = retained('build.json')
    outputs = terminal_outputs(decode(build_raw), request, signed)
    bindings = {'buildSha256':sha(build_raw),'originalSummarySha256':sha(retained('summary.json')),'roles':{}}
    rows = {}
    for role, tag in zip(ORDER, request['images']):
        digest = RECOVERY_DIGESTS[role]
        require(outputs[tag] == digest and not any(os.path.lexists(OUT/role/file) for file in
                ('file-inventory.json','syft.json','grype-input.json','grype.json')), 'RECOVERY_DIGEST_OR_SCAN_SCOPE')
        files = {name:retained(Path(role)/name) for name in
                 ('tag.json','manifest.json','config.json','provenance.json','signed-checks.json')}
        checks = decode(files['signed-checks.json'])
        descriptor = decode(files['manifest.json'])['config']
        package = tag.rsplit('/',1)[1].split(':',1)[0]
        require(set(checks) == set(SIGNED_KEYS) and all(value is True for value in checks.values())
                and 'sha256:'+sha(files['manifest.json']) == digest
                and descriptor['digest'] == 'sha256:'+sha(files['config.json'])
                and descriptor['size'] == len(files['config.json'])
                and unquote(decode(files['tag.json'])['version']).endswith(f'/packages/{package}/versions/{digest}'),
                'RETAINED_ROLE_EVIDENCE_BINDING')
        reference = tag.rsplit(':',1)[0]+'@'+digest
        rows[role] = (reference,digest,files['manifest.json'],files['config.json'])
        bindings['roles'][role] = {name:sha(raw) for name,raw in files.items()}
    return rows,bindings


def recover_local(context, signed):
    h, decode = context['h'], context['p']['decode']
    save = h['save']
    target = OUT/RECOVERY
    require(not os.path.lexists(target), 'WHITEOUT_RECOVERY_ALREADY_CLAIMED')
    rows, bindings = recovery_inputs(context, signed)
    with ExitStack() as stack:
        scanning = scanner_context(stack,h,decode)
        empty = stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-v2-role-local-',dir='/root'))
        env = {'HOME':'/root','PATH':'/usr/bin:/bin','LC_ALL':'C',
               'DOCKER_HOST':'unix:///var/run/docker.sock','DOCKER_CONFIG':empty}
        context = {**scanning,**context,'env':env}
        target.mkdir(mode=0o700)
        save(target/'retained-evidence-bindings.json',encoded({'buildId':JOB,'requestSha256':REQUEST,
             'checkpoint':'7594520112','mechanismSha256':sha(Path(__file__).read_bytes()),**bindings}))
        parent = os.open(OUT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        save(target/'grype-db.json',encoded(scanning['db']))
        result = {}
        for role in ORDER:
            reference,digest,manifest,config = rows[role]
            directory = target/role
            directory.mkdir(mode=0o700)
            try:
                result[role] = inventory_and_scan(role,reference,digest,manifest,context,directory,
                                                  retained_config=config)
            except Exception as error:
                label = str(error)
                result[role] = {'digest':digest,'hold':label if re.fullmatch('[A-Z][A-Z0-9_]{2,99}',label)
                                else 'LOCAL_EVIDENCE_UNAVAILABLE'}
            print(json.dumps({'role':role,**result[role]},sort_keys=True),flush=True)
        save(target/'summary.json',encoded({'buildId':JOB,'requestSha256':REQUEST,'roles':result,
             'technicalReviewRequired':True,'productEnabled':False,'productionEnabled':False}))
        return int(any('hold' in row or row.get('acceptanceBlockers') for row in result.values()))


def main(args):
    mechanism = sha(Path(__file__).read_bytes())
    if args == ['--print-approval']:
        print(approval_body(mechanism))
        return 0
    recovery = args == ['--recover-local-whiteout-7594520112']
    require(os.geteuid() == 0 and not sys.flags.optimize and len(args) == 1
            and (recovery or re.fullmatch(r'--approval-comment=[0-9]{10,16}', args[0])), 'OWNER_APPROVAL_REQUIRED')
    os.umask(0o077)
    # Bootstrap the same pinned execution-guard primitives, without invoking its submission path.
    path = ROOT/'scripts/step05-v2-four-role-build-once.py'
    raw = path.read_bytes()
    require(sha(raw) == PINS[path.name], 'HELPER_PIN')
    guard = {'__file__':str(path),'__name__':'step05_verify_guard'}
    exec(compile(raw, str(path), 'exec'), guard)
    v, c, reconciler, signed = [guard['load'](name, PINS[name]) for name in list(PINS)[1:]]
    h = guard['load']('step05-a3v-post-build.py', v['SCANNER_CUSTODY_PIN'])
    p = guard['load']('step05-a3v-managed-provenance.py', v['REUSE_PIN'])
    decode, save = p['decode'], h['save']
    read = p['bounded_read']
    ack = decode(read(JOURNAL/'003-BUILD_ACCEPTED.json', 65536, private=True))
    approval = decode(read(JOURNAL/'approval.json', 65536, private=True))
    request_raw = read(JOURNAL/'exact-request.json', 65536, private=True)
    require(ack['buildId'] == JOB and ack['event'] == 'BUILD_ACCEPTED' and ack['approvalComment'] == '7591239781'
            and approval['commentId'] == ack['approvalComment'] and ack['requestSha256'] == sha(request_raw) == REQUEST
            and ack['mechanismSha256'] == PINS[path.name], 'CONSUMED_ATTEMPT_BINDING')
    request = decode(request_raw)
    manifest_raw, config_raw, proof_raw = [read(BASE/name, LIMIT) for name in
                                           ('manifest.json','config.json','sbom-reconciliation.json')]
    require('sha256:'+sha(manifest_raw) == guard['BASE']
            and sha(config_raw) == v['RISK_CONFIG']
            and sha(proof_raw) == '0f13297561901e680056f95dcb25afb1f7c28e12e4a7dc3b118dfb976e30e4dc',
            'FROZEN_BASE_INPUTS')
    base_manifest, base_config, base_proof = map(decode, (manifest_raw, config_raw, proof_raw))
    base_files = {row['path'].lstrip('/'):(row['kind'],row['value']) for row in base_proof['files']}
    closure_raw = (ASSETS/'v2-custom-base-closure.json').read_bytes()
    admission_raw = read(BASE/'001-AUTHORITY_ADMISSION.json', LIMIT)
    require(sha(admission_raw) == guard['FROZEN']['001-AUTHORITY_ADMISSION.json']
            and sha(closure_raw) == decode(admission_raw)['debianSecurityFreshness']['closureSha256'],
            'BASE_CLOSURE_PIN')
    context = {'h':h,'p':p,'v':v,'c':c,'reconciler':reconciler,'request':request,
               'base_manifest':base_manifest,'base_config':base_config,'base_proof':base_proof,
               'base_files':base_files,'closure':decode(closure_raw)}
    if recovery:
        return recover_local(context, signed)
    comment_id = args[0].split('=',1)[1]
    key = h['pinned'](h['KEY'], h['KEY_SHA'])
    require(not os.path.lexists(OUT), 'VERIFICATION_ALREADY_CLAIMED')
    bootstrap = guard['load']('step05-v2-base-build-once.py', guard['BASE_HELPERS'])
    _, a3v, _, _, _ = bootstrap['load']()
    git_api = guard['GIT_API'] + '/issues/'
    status, comment = a3v['HTTP']('').json('GET', 'api.github.com', git_api+'comments/'+comment_id, auth=False)
    require(status == 200 and str(comment.get('id')) == comment_id and int(comment_id) > 7591294083
            and comment.get('issue_url') == 'https://api.github.com'+git_api+'17'
            and comment.get('user', {}).get('id') == 354381495
            and comment['user'].get('login') == guard['OWNER']
            and comment.get('body', '').strip() == approval_body(mechanism), 'EXACT_OWNER_APPROVAL_REQUIRED')
    with ExitStack() as stack:
        scanning = scanner_context(stack, h, decode)
        capture = h['capture']
        sdk,sdk_env,env,token = h['owner_tools'](lambda _:None)
        empty = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-v2-role-empty-',dir='/root')))
        credentials = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-v2-role-auth-',dir='/root')))
        auth = base64.b64encode(b'oauth2accesstoken:'+token).decode()
        save(credentials/'config.json', encoded({'auths':{h['REGISTRY']:{'auth':auth}}}))
        env = {**env,'DOCKER_CONFIG':str(empty)}
        pull_env = {**env,'DOCKER_CONFIG':str(credentials)}
        api = h['HTTP'](token.decode('ascii'))
        build_raw = capture(sdk+['builds','describe',JOB,'--region=asia-south1','--format=json'],sdk_env,60)
        build = decode(build_raw)
        outputs = terminal_outputs(build, request, signed)
        signed.update(JOB=JOB,SRC=request['source']['gitSource']['revision'],
                      TAG=guard['ATTEMPT'], ROLES={role:(tag.rsplit('/',1)[1].split(':')[0],outputs[tag][7:])
                                                  for role,tag in zip(ORDER,request['images'])})
        OUT.mkdir(mode=0o700)
        parent = os.open(JOURNAL,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        save(OUT/'build.json',build_raw)
        save(OUT/'grype-db.json',encoded(scanning['db']))
        save(OUT/'approval.json',encoded({'commentId':comment_id,'verifierSha256':mechanism,'body':approval_body(mechanism)}))
        ctx = {**scanning,**context,'signed':signed,'sdk':sdk,'sdk_env':sdk_env,'env':env,
               'api':api,'key':key,'build':build,'pull_env':pull_env}
        result = {}
        for role, tag in zip(ORDER,request['images']):
            directory = OUT/role
            directory.mkdir(mode=0o700)
            try:
                result[role] = collect_role(role,tag,outputs[tag],ctx,directory)
            except Exception as error:
                label = str(error)
                result[role] = {'digest':outputs[tag],'hold':label if re.fullmatch('[A-Z][A-Z0-9_]{2,99}',label)
                                else 'EVIDENCE_UNAVAILABLE'}
            print(json.dumps({'role':role,**result[role]},sort_keys=True),flush=True)
        save(OUT/'summary.json',encoded({'buildId':JOB,'requestSha256':REQUEST,'roles':result,
                                         'technicalReviewRequired':True,'productEnabled':False,'productionEnabled':False}))
        return int(any('hold' in row or row.get('acceptanceBlockers') for row in result.values()))


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (Exception, KeyboardInterrupt) as e:
        label = str(e)
        print('V2_FOUR_ROLE_VERIFICATION_HOLD='+(label if re.fullmatch('[A-Z][A-Z0-9_]{2,99}', label)
                                                else 'EVIDENCE_UNAVAILABLE'), file=sys.stderr)
        raise SystemExit(1)
