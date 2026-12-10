#!/usr/bin/env python3
"""Collect one approved new-image evidence batch from the consumed V2 Build."""
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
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
CONTINUATION = 'layer-continuation-7594843430'
CONSOLIDATED = 'consolidated-local-7595402632'
LAYER_CONTINUATION_PIN = 'de83eee53d790ddcc2e9a916c2886941f8d62c81ec5366097803f205f6475213'
ETC_LOWER = (0,0,0o755,1796898463,{})
ETC_FINAL = dict(zip(ORDER, ((97,1796916923),(97,1796916942),(96,1796916953),(96,1796916964))))
PREVIOUS_RECOVERY_PIN = 'ca34ed5b0db2f764441e779183604ff85729aa973a8e89ddfb96b2db8125b21f'
READER_MARKERS = {
    2:'app', 5:'app/features', 7:'app/features/marketplace', 10:'app/features/media',
    11:'app/features/service-providers', 16:'app/features/shared', 17:'app/features/stores',
    19:'app/functions', 22:'app/functions/staging-marketplace/four-role', 39:'app/scripts',
    90:'app/deployment', 93:'app/deployment/four-role/reader',
}
DOCKERFILES = dict(zip(ORDER, (
    '604e665e1fe56f63cfbca70d4e72a4bb0e3f3f9dffd4808255c297fec5bbea63',
    '5ef0150b1d28596cab86c4a141993791c27bdb21f21bd14d9fbdcd4e3fa659f6',
    '7437c64407c0da4481d4ea696f447db14af255dff5314446f64ff7626ae38a6b',
    'ea2f8057dbf73d16b353499d74ee9d34f0595905bcd68e035ec3a7f039459363',
)))
ROOT_DIRS = {'dev','etc','proc','sys'}
ROOT_OPAQUE = {'dev','proc','sys'}
OPAQUE = '.wh..wh..opq'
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


def role_recipe(role):
    raw = (ASSETS/('Dockerfile.'+role)).read_bytes()
    require(sha(raw) == DOCKERFILES[role], 'ROLE_DOCKERFILE_SOURCE_PIN')
    lines = raw.decode().splitlines()
    argv = ['/nodejs/bin/node','scripts/step05-four-role-image-import-check.mjs',role]
    run = 'RUN --network=none ' + json.dumps(argv)
    runtime = lines[max(i for i,line in enumerate(lines) if line.startswith('FROM '))+1:]
    require(runtime.count(run) == 1 and runtime.count('WORKDIR /app') == 1, 'ROLE_SIGNED_RECIPE')
    copies = {json.loads(line[line.index('['):])[1].lstrip('/')
              for line in runtime if line.startswith('COPY ') and '[' in line}
    require(copies and all(path.startswith('app/') for path in copies), 'ROLE_COPY_SCOPE')
    deps = any(line.startswith('COPY --from=dependencies ') and line.endswith(' /app/node_modules')
               for line in runtime)
    directories = {str(parent) for path in copies for parent in PurePosixPath(path).parents if str(parent) != '.'}
    if deps:
        directories.add('app/node_modules')
    return argv,copies,directories,deps


def directory_metadata(member):
    # Tar headers may carry permission bits with or without the directory type bit.
    return (member.uid,member.gid,member.mode & 0o7777,member.mtime,
            {key:value for key,value in member.pax_headers.items() if key not in ('path','mtime')})


def import_check_layer(config, argv):
    history = [item for item in config['history'] if not item.get('empty_layer',False)]
    require(len(history) == len(config['rootfs']['diff_ids']), 'ROLE_LAYER_HISTORY')
    actual = history[-1]['created_by']
    allowed = {'RUN '+' '.join(argv)+' # buildkit',
               'RUN '+json.dumps(argv)+' # buildkit',
               'RUN '+json.dumps(argv,separators=(',',':'))+' # buildkit'}
    require(actual in allowed, 'FINAL_LAYER_NOT_SIGNED_IMPORT_CHECK')


def layer_inventory(path, count, config, decode, safe_path, app_files, role, observations):
    argv,copies,directories,deps = role_recipe(role)
    prior = {}
    evidence = {}
    all_markers = []
    outside_layers = []
    with tarfile.open(path, 'r') as archive:
        with archive.extractfile('manifest.json') as index:
            image, = decode(index.read())
        for number,name in enumerate(image['Layers']):
            additions = {}
            opaque = {}
            outside = {}
            inherited = number < count
            with archive.extractfile(name) as raw:
                compressed = raw.read(2) == b'\x1f\x8b'
                raw.seek(0)
                with (gzip.GzipFile(fileobj=raw) if compressed else raw) as layer:
                    with tarfile.open(fileobj=layer, mode='r|') as members:
                        for member in members:
                            name = safe_path(member.name)
                            pos = PurePosixPath(name)
                            parent = str(pos.parent)
                            if pos.name.startswith('.wh.'):
                                require(parent not in opaque, 'ROLE_LAYER_DUPLICATE_ENTRY')
                                require(pos.name == OPAQUE and member.isfile() and member.size == 0,
                                        'ROLE_WHITEOUT_TYPE')
                                opaque[parent] = member
                                all_markers.append({'layer':number,'path':name})
                                continue
                            require(name not in additions, 'ROLE_LAYER_DUPLICATE_ENTRY')
                            additions[name] = directory_metadata(member) if member.isdir() else None
                            if inherited:
                                continue
                            in_deps = deps and name.startswith('app/node_modules/')
                            if not (name.startswith('app/') or name == 'app'):
                                require(member.isdir() and name in ROOT_DIRS, 'ROLE_LAYER_PATH_SCOPE')
                                outside[name] = additions[name]
                                continue
                            require((member.isdir() and (name in directories or in_deps))
                                    or ((member.isfile() or member.issym()) and (name in copies or in_deps)),
                                    'ROLE_RECIPE_PATH_SCOPE')
                            require(name not in prior or (prior[name] is not None and member.isdir()),
                                    'ROLE_LAYER_REPLACEMENT')
                            if member.isfile() and name in app_files:
                                with members.extractfile(member) as data:
                                    magic = data.read(4)
                                    if magic.startswith(b'MZ') or magic in (b'\x7fELF', b'\x00asm', b'\xfe\xed\xfa\xcf',
                                             b'\xcf\xfa\xed\xfe') or re.search(r'\.(?:node|so(?:\.[\w.]+)?|dll|dylib|wasm|a|exe)$', name):
                                        hashed = hashlib.sha256(magic)
                                        while chunk := data.read(1024*1024):
                                            hashed.update(chunk)
                                        if ('sha256',hashed.hexdigest()) == app_files[name]:
                                            evidence[name] = {'magic':magic.hex(),'sha256':hashed.hexdigest()}
            if inherited:
                for target in opaque:
                    prior = {key:value for key,value in prior.items() if not key.startswith(target+'/')}
            else:
                outside_targets = set(opaque)-{key for key in opaque if key == 'app' or key.startswith('app/')}
                if outside or outside_targets:
                    observations['rootLayer'] = {'layer':number,'directories':outside,
                        'lowerDirectories':{key:prior[key] for key in outside if key in prior},
                        'markers':{key:directory_metadata(opaque[key]) for key in sorted(outside_targets)}}
                    require(number == len(image['Layers'])-1 and set(outside) == ROOT_DIRS
                            and outside_targets == ROOT_OPAQUE, 'ROLE_LAYER_PATH_SCOPE')
                    import_check_layer(config,argv)
                    for key,metadata in outside.items():
                        require(metadata[:3] == (0,0,0o755) and not metadata[4], 'ROOT_DIRECTORY_METADATA')
                        before = prior.get(key)
                        if key in prior:
                            observed_layer, observed_mtime = ETC_FINAL[role]
                            exact_etc_mtime = (key == 'etc' and number == observed_layer
                                               and before == ETC_LOWER
                                               and metadata == (*ETC_LOWER[:3],observed_mtime,ETC_LOWER[4]))
                            require(before == metadata or exact_etc_mtime, 'INHERITED_DIRECTORY_METADATA_CHANGED')
                        else:
                            require(not any(path.startswith(key+'/') for path in prior), 'ROOT_DIRECTORY_NOT_EMPTY')
                    outside_layers.append(number)
                for target,marker in opaque.items():
                    root_marker = target in outside_targets
                    if root_marker:
                        require(marker.uid == marker.gid == 0 and marker.mode & 0o7777 == 0o755,
                                'ROOT_OPAQUE_METADATA')
                    else:
                        require((target in directories or (deps and target.startswith('app/node_modules/')))
                                and marker.uid == marker.gid == 65532 and marker.mode & 0o7777 == 0o755,
                                'APP_OPAQUE_SCOPE_OR_METADATA')
                    require(not (set(marker.pax_headers)-{'path','mtime','atime','ctime'})
                            and additions.get(target,prior.get(target)) is not None, 'OPAQUE_TARGET_NOT_DIRECTORY')
                    require(not any(key.startswith(target+'/') for key in prior), 'OPAQUE_HIDES_LOWER_ENTRY')
            prior.update(additions)
    inherited_markers = [item['path'] for item in all_markers if item['layer'] < count]
    require(tuple(inherited_markers) == BASE_WHITEOUTS, 'UNEXPECTED_INHERITED_WHITEOUTS')
    if role == 'reader':
        expected = [{'layer':layer,'path':target+'/'+OPAQUE} for layer,target in READER_MARKERS.items()]
        actual = [item for item in all_markers if count <= item['layer'] and item['path'].startswith('app/')]
        require(len(image['Layers']) == 97 and actual == expected and outside_layers == [96],
                'READER_DIAGNOSTIC_SHAPE_CHANGED')
    return evidence,all_markers,outside_layers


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


def inherited_inventory(files, base_files):
    require(all(files.get(path) == entry for path, entry in base_files.items()), 'BASE_FILES_CHANGED')


def failure_label(error):
    label = str(error)
    return label if re.fullmatch('[A-Z][A-Z0-9_]{2,99}',label) else 'LOCAL_EVIDENCE_UNAVAILABLE'


def checked_stage(blockers, name, operation):
    try:
        return operation()
    except Exception as error:
        blockers[name] = failure_label(error)
        return None


def verify_context_pin(request, role, app):
    step = next(step for step in request['steps'] if step['id'] == 'v2-prepare-'+role)
    expected, = re.findall(r"assert.equal\(hash\(bytes\),'([a-f0-9]{64})'\);",step['script'])
    require(app.get('app/deployment/four-role/source-provenance.json') == ('sha256',expected),
            'PACKAGED_CONTEXT_PIN')


def verify_role_links(app):
    for name,(kind,target) in app.items():
        if kind != 'symlink':
            continue
        parent = list(PurePosixPath(name).parent.parts)
        pending = target.split('/')
        count = 0
        require(target and not target.startswith('/'),'ROLE_LINK_ESCAPE')
        while pending:
            part,*pending = pending
            if part in ('','.'):
                continue
            if part == '..':
                require(len(parent)>1,'ROLE_LINK_ESCAPE')
                parent.pop()
                continue
            parent.append(part)
            entry = app.get('/'.join(parent))
            if entry is not None and entry[0] == 'symlink':
                count += 1
                require(count<=40 and entry[1] and not entry[1].startswith('/'),'ROLE_LINK_ESCAPE_OR_CYCLE')
                parent.pop()
                pending = entry[1].split('/') + pending


def verify_sbom_source(policy, verifier, scanner, sbom, record):
    document = policy['decode'](sbom)
    require(document['descriptor']['name']=='syft' and document['source']['type']=='image','SBOM_TOOL_OR_TYPE')
    source = verifier['archive_scan_input'](policy,sbom,record['child'],record['configSha256'],
                                             record,record['archiveSha256'])
    scanner['verify_sbom'](sbom,source,'sha256:'+record['configSha256'])
    return source


def supplement(policy, verifier, sbom, base_proof, closure):
    corrected, added = verifier['supplemented_scan_sbom'](
        policy,sbom,{**base_proof,'sbomSha256':sha(sbom)},closure)
    packages = policy['decode'](corrected)['artifacts']
    for name,control in base_proof['packages'].items():
        candidates = [row for row in packages if row['type']=='deb' and row['name']==name]
        require(len(candidates)==1,'DEBIAN_PACKAGE_IDENTITY')
        package, = candidates
        metadata = package.get('metadata',{})
        expected_paths = {row['path'] for row in base_proof['files'] if row['source']==name}
        require(package['version']==control['version']
                and all(metadata.get(key)==control[key] for key in ('architecture','source','sourceVersion'))
                and expected_paths <= {row['path'] for row in metadata.get('files',[])},
                'DEBIAN_PACKAGE_OWNERSHIP')
    return corrected,added


def verify_grype_result(h,p,sbom,raw,source,config_id,db,db_identity):
    document, result = p['decode'](sbom), p['decode'](raw)
    descriptor = result['descriptor']
    settings = descriptor['configuration']
    distro = document['distro']
    require(descriptor['name']=='grype' and result['source']=={
        'type':document['source']['type'],'target':document['source']['metadata']}
        and result['distro']['name']==distro['id'] and result['distro']['version']==distro['versionID'],
        'GRYPE_SOURCE_BINDING')
    require(descriptor['db']['status']==db,'GRYPE_DB_CHANGED')
    # Pin the four built-in kernel/header rules observed in the retained Grype output.
    # Any actual ignored finding or extra filter in a derivative remains a HOLD.
    defaults = '77b617909990589e01e465644fcf3a682e0ea89eaac0f3e69408a9a4808f79ac'
    require(not result.get('ignoredMatches') and not any(settings[key] for key in
        ('only-fixed','only-notfixed','ignore-wontfix','vex-documents','vex-add'))
        and (settings['ignore']==[] or sha(encoded(settings['ignore']))==defaults),
        'GRYPE_FINDINGS_FILTERED')
    return h['scan_summary'](sbom,raw,source,'sha256:'+config_id,db_identity)


def prepare_inventory(stack, role, reference, digest, manifest_raw, ctx, *, retained_config=None):
    h, p, v, c = (ctx[k] for k in ('h','p','v','c'))
    decode, capture = p['decode'], h['capture']
    env = ctx['env']
    docker = [h['DOCKER']]
    manifest = decode(manifest_raw)
    descriptor = manifest['config']
    identity = c['local_image_identity'](decode(capture(docker+['image','inspect',reference], env)),
                                         reference, manifest_raw, decode)
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-pinned-scan-', dir='/var/tmp')))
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
    require(retained_config is None or config_raw == retained_config, 'RETAINED_CONFIG_CHANGED')
    count = config_bindings(manifest, decode(config_raw), ctx['base_manifest'], ctx['base_config'], role)
    files, whiteouts = ctx['reconciler']['image_files'](archive, decode, c['safe_path'])
    base_files = ctx['base_files']
    app = {path: entry for path, entry in files.items() if path not in base_files}
    observations, blockers = {}, {}
    checked_stage(blockers,'inherited',lambda:inherited_inventory(files,base_files))
    checked_stage(blockers,'appScope',lambda:require(app and all(path.startswith('app/') for path in app),'ROLE_FILE_SCOPE'))
    layers = checked_stage(blockers,'layers',lambda:layer_inventory(
        archive,count,decode(config_raw),decode,c['safe_path'],app,role,observations))
    if layers is not None:
        native, markers, root_layers = layers
        checked_stage(blockers,'whiteoutReplay',lambda:require(
            whiteouts == [item['path'] for item in markers], 'WHITEOUT_REPLAY_DIVERGED'))
    if all(path.startswith('app/') for path in app):
        checked_stage(blockers,'links',lambda:verify_role_links(app))
    checked_stage(blockers,'context',lambda:verify_context_pin(ctx['request'],role,app))
    os.chown(archive, 0, user.pw_gid)
    archive.chmod(0o440)
    checked_stage(blockers,'scannerArchiveAccess',lambda:h['capture'](
        ctx['run']+['/usr/bin/test','-r',str(archive)],ctx['scan_env'],15))
    inventory = None if blockers else {'inheritedFiles':len(base_files),'layerWhiteouts':markers,
        'rootDirectoryLayers':root_layers,'added':app,'nativeOrWasm':native,'archiveSha256':archive_sha}
    return {'blockers':blockers,'observations':observations,'inventory':inventory,'app':app,'files':files,
            'archive':archive,'config':config_raw,'identity':identity,'reference':reference,'digest':digest}


def inventory_and_scan(role, reference, digest, manifest_raw, ctx, directory, *, retained_config=None):
    with ExitStack() as stack:
        prepared = prepare_inventory(stack,role,reference,digest,manifest_raw,ctx,retained_config=retained_config)
        if retained_config is None:
            ctx['h']['save'](directory/'config.json',prepared['config'])
        return finish_inventory_and_scan(prepared,ctx,directory)


def finish_inventory_and_scan(prepared, ctx, directory):
    h,p,v,c = (ctx[key] for key in ('h','p','v','c'))
    save,decode = h['save'],p['decode']
    reference,digest,files,app,archive = (prepared[key] for key in ('reference','digest','files','app','archive'))
    run, user, base_proof = ctx['run'],ctx['user'],ctx['base_proof']
    work = archive.parent
    if prepared['observations']:
        save(directory/'root-layer-evidence.json',encoded(prepared['observations']))
    if prepared['blockers']:
        return {'digest':digest,'blockers':prepared['blockers']}
    inventory = prepared['inventory']
    save(directory/'file-inventory.json',encoded(inventory))
    config_id = sha(prepared['config'])
    archive_sha = inventory['archiveSha256']
    native = inventory['nativeOrWasm']
    identity = prepared['identity']
    sbom = h['evidence_call'](run+[str(ctx['tools']/'syft'),'scan','--from','docker-archive',str(archive),
                                 '--scope','squashed','-o','syft-json'], ctx['scan_env'], directory/'syft.json', 600)
    require(len(sbom) <= LIMIT, 'SBOM_LIMIT')
    record = {'child':reference,'configSha256':config_id,'archiveSha256':archive_sha,
              'sourcePath':str(archive),'sbomSha256':sha(sbom)}
    blockers = {}
    scan_source = checked_stage(blockers,'sbomIdentity',lambda:verify_sbom_source(p,v,h,sbom,record))
    ownership = {row['path'].lstrip('/'): (row['source'], files[row['path'].lstrip('/')])
                 for row in base_proof['files']}
    ownership.update({path: ('role-added', entry) for path, entry in app.items()})
    checked_stage(blockers,'fileCoverage',lambda:c['reconcile'](files,ownership,decode(sbom)))
    supplied = checked_stage(blockers,'packageCoverage',lambda:supplement(p,v,sbom,base_proof,ctx['closure']))
    if blockers:
        return {'digest':digest,'blockers':blockers}
    corrected, added = supplied
    save(directory/'sbom-verified.json',encoded(record))
    grype_input = work/'sbom.json'
    save(grype_input, corrected)
    os.chown(grype_input, 0, user.pw_gid)
    grype_input.chmod(0o440)
    save(directory/'scanner-custody.json', encoded({**record,'grypeInputSbomSha256':sha(corrected),
                                                   'supplementedDebianPackages':added}))
    save(directory/'grype-input.json', corrected)
    built = ctx['db_identity'][0]
    require(0 <= (datetime.now(timezone.utc)-built).total_seconds() <= 172800, 'GRYPE_DB_EXPIRED')
    h['capture'](run+['/usr/bin/test','-r',str(grype_input)],ctx['scan_env'],15)
    grype = h['evidence_call'](run+[str(ctx['tools']/'grype'),'sbom:'+str(grype_input),'-o','json'],
                             ctx['scan_env'], directory/'grype.json', 600)
    require(len(grype) <= LIMIT and grype_input.read_bytes() == corrected, 'GRYPE_INPUT_OR_LIMIT')
    scan = verify_grype_result(h,p,corrected,grype,scan_source,config_id,ctx['db'],ctx['db_identity'])
    save(directory/'grype-verified.json',encoded({
        'grypeSha256':sha(grype),'sbomSha256':sha(corrected),'dbSha256':sha(encoded(ctx['db']))}))
    blockers = []
    if any(scan['severity'].get(level,0) for level in ('Critical','High','Unknown')):
        blockers.append('FINDINGS_REQUIRE_EXACT_DISPOSITION')
    if native:
        blockers.append('ROLE_NATIVE_INVENTORY_REVIEW_REQUIRED')
    return {'digest':digest,'configDigest':'sha256:'+config_id,'signedProvenance':'PASS',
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


def recover_local(context, signed, approval_comment):
    h, decode = context['h'], context['p']['decode']
    save = h['save']
    target = OUT/CONSOLIDATED
    require(not os.path.lexists(target), 'WHITEOUT_RECOVERY_ALREADY_CLAIMED')
    rows, bindings = recovery_inputs(context, signed)
    p = context['p']
    consumed = OUT/RECOVERY
    previous = p['bounded_read'](consumed/'summary.json',LIMIT,private=True)
    require(p['decode'](previous) == {
        'buildId':JOB,'requestSha256':REQUEST,'technicalReviewRequired':True,
        'productEnabled':False,'productionEnabled':False,'roles':{
            role:{'digest':digest,'hold':'UNEXPECTED_WHITEOUT_SEQUENCE'} for role,digest in RECOVERY_DIGESTS.items()
        }}, 'SECOND_WHITEOUT_CHECKPOINT')
    require(p['decode'](p['bounded_read'](consumed/'retained-evidence-bindings.json',LIMIT,private=True)) == {
        'buildId':JOB,'requestSha256':REQUEST,'checkpoint':'7594520112',
        'mechanismSha256':PREVIOUS_RECOVERY_PIN,**bindings,
    },'SECOND_WHITEOUT_EVIDENCE_BINDING')
    require(not any(os.path.lexists(consumed/role/file) for role in ORDER for file in
                ('file-inventory.json','syft.json','grype-input.json','grype.json')), 'CONTINUATION_SCAN_SCOPE')
    bindings['consumedRecoverySummarySha256'] = sha(previous)
    third = OUT/CONTINUATION
    latest = p['bounded_read'](third/'summary.json',LIMIT,private=True)
    require(decode(latest) == {'buildId':JOB,'requestSha256':REQUEST,'technicalReviewRequired':True,
        'productEnabled':False,'productionEnabled':False,'roles':{
            role:{'digest':digest,'hold':'INHERITED_DIRECTORY_METADATA_CHANGED'} for role,digest in RECOVERY_DIGESTS.items()
        }},'EXACT_TIMESTAMP_CHECKPOINT')
    require(decode(p['bounded_read'](third/'retained-evidence-bindings.json',LIMIT,private=True)) == {
        'buildId':JOB,'requestSha256':REQUEST,'checkpoint':'7594843430',
        'mechanismSha256':LAYER_CONTINUATION_PIN,**bindings,
    },'TIMESTAMP_CHECKPOINT_RECEIPT')
    bindings['timestampCheckpointSha256'] = sha(latest)
    bindings['timestampEvidenceSha256'] = {}
    for role in ORDER:
        require(not any(os.path.lexists(third/role/file) for file in
            ('file-inventory.json','syft.json','grype-input.json','grype.json')), 'TIMESTAMP_SCAN_SCOPE')
        raw = p['bounded_read'](third/role/'root-layer-evidence.json',LIMIT,private=True)
        evidence = decode(raw)['rootLayer']
        layer,mtime = ETC_FINAL[role]
        root = evidence['directories']
        require(evidence['layer']==layer and set(root)==ROOT_DIRS
                and evidence['lowerDirectories']['etc']==list(ETC_LOWER)
                and root['etc']==[*ETC_LOWER[:3],mtime,{}]
                and all(row[:3]==[0,0,0o755] and row[4]=={} for row in root.values())
                and evidence['markers']=={name:[0,0,0o755,0,{}] for name in ROOT_OPAQUE},
                'OWNER_TIMESTAMP_EVIDENCE_CHANGED')
        bindings['timestampEvidenceSha256'][role] = sha(raw)
    with ExitStack() as stack:
        preflight = {}
        scanning = checked_stage(preflight,'scanner',lambda:scanner_context(stack,h,decode))
        empty = stack.enter_context(tempfile.TemporaryDirectory(prefix='oldx-v2-role-local-',dir='/root'))
        env = {'HOME':'/root','PATH':'/usr/bin:/bin','LC_ALL':'C',
               'DOCKER_HOST':'unix:///var/run/docker.sock','DOCKER_CONFIG':empty}
        # A stale DB must not prevent local archive and overlay diagnostics.
        # File readability uses only the existing account, independent of scanner tools.
        user = pwd.getpwnam('bajuto-dev')
        local = {'user':user,'run':['/usr/sbin/runuser','-u',user.pw_name,'--'],
                 'scan_env':{'HOME':user.pw_dir,'PATH':'/usr/bin:/bin','LC_ALL':'C'}}
        context = {**local,**(scanning or {}),**context,'env':env}
        prepared, result = {}, {}
        for role,(reference,digest,manifest,config) in rows.items():
            blockers = {}
            work = checked_stage(blockers,'archiveCustody',lambda:prepare_inventory(
                stack,role,reference,digest,manifest,context,retained_config=config))
            if work is not None:
                prepared[role] = work
                blockers.update(work['blockers'])
            result[role] = {'digest':digest,'blockers':blockers}
        print(json.dumps({'preflight':preflight,'roles':result},sort_keys=True),flush=True)
        if preflight or not any(not row['blockers'] for row in result.values()):
            return 1
        target.mkdir(mode=0o700)
        save(target/'retained-evidence-bindings.json',encoded({'buildId':JOB,'requestSha256':REQUEST,
             'checkpoint':'7595402632','recoveryApprovalComment':approval_comment,
             'mechanismSha256':sha(Path(__file__).read_bytes()),**bindings}))
        parent = os.open(OUT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        save(target/'grype-db.json',encoded(scanning['db']))
        for role,work in prepared.items():
            directory = target/role
            directory.mkdir(mode=0o700)
            errors = {}
            complete = checked_stage(errors,'scanPipeline',lambda:finish_inventory_and_scan(work,context,directory))
            result[role] = complete if complete is not None else {'digest':work['digest'],'blockers':errors}
            print(json.dumps({'role':role,**result[role]},sort_keys=True),flush=True)
        save(target/'summary.json',encoded({'buildId':JOB,'requestSha256':REQUEST,'roles':result,
             'technicalReviewRequired':True,'productEnabled':False,'productionEnabled':False}))
        return int(any('hold' in row or row.get('blockers') or row.get('acceptanceBlockers') for row in result.values()))


def main(args):
    mechanism = sha(Path(__file__).read_bytes())
    if args == ['--print-approval']:
        print(approval_body(mechanism))
        return 0
    recovery = (len(args)==2 and args[0]=='--continue-local-consolidated-7595402632'
                and re.fullmatch(r'--local-approval-comment=[0-9]{10,16}',args[1])
                and int(args[1].split('=',1)[1])>7595402632)
    require(os.geteuid() == 0 and not sys.flags.optimize and (recovery
            or (len(args)==1 and re.fullmatch(r'--approval-comment=[0-9]{10,16}',args[0]))),
            'OWNER_APPROVAL_REQUIRED')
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
        return recover_local(context, signed,args[1].split('=',1)[1])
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
        return int(any('hold' in row or row.get('blockers') or row.get('acceptanceBlockers') for row in result.values()))


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (Exception, KeyboardInterrupt) as e:
        label = str(e)
        print('V2_FOUR_ROLE_VERIFICATION_HOLD='+(label if re.fullmatch('[A-Z][A-Z0-9_]{2,99}', label)
                                                else 'EVIDENCE_UNAVAILABLE'), file=sys.stderr)
        raise SystemExit(1)
