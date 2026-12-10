"""Focused archive fixtures for the two confirmed derivative layer gates."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import io
import os
import re
from types import SimpleNamespace
from unittest.mock import patch
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent
VERIFY = runpy.run_path(str(SCRIPTS/'step05-v2-verify-four-role-build.py'))
SAFE_PATH = runpy.run_path(str(SCRIPTS/'step05-v2-collect-final-base.py'))['safe_path']
DIRECTORY, FILE = tarfile.DIRTYPE, tarfile.REGTYPE


def entry(name, kind, uid=0, mode=0o755, mtime=0, data=b''):
    info = tarfile.TarInfo(name)
    info.uid = info.gid = uid
    info.mode, info.mtime, info.type, info.size = mode, mtime, kind, len(data)
    return info, data


def tar_entries(stream, entries):
    for info, data in entries:
        stream.addfile(info, io.BytesIO(data))


def archive(path, layers):
    names = [f'{index}.tar' for index in range(len(layers))]
    with tarfile.open(path, 'w') as outer:
        manifest = json.dumps([{'Layers':names}]).encode()
        tar_entries(outer, [entry('manifest.json',FILE,data=manifest)])
        for name, rows in zip(names,layers):
            inner = io.BytesIO()
            with tarfile.open(fileobj=inner,mode='w') as layer:
                tar_entries(layer,rows)
            tar_entries(outer,[entry(name,FILE,data=inner.getvalue())])


class LayerGates(unittest.TestCase):
    def replay(self, role='reader', change=None):
        argv, _, _, _ = VERIFY['role_recipe'](role)
        length = 97 if role == 'reader' else 4
        layers = [[] for _ in range(length)]
        layers[0] = [entry('etc',DIRECTORY,mtime=18),entry('etc/passwd',FILE,data=b'inherited')]
        layers[1] = [entry('nodejs',DIRECTORY),entry('nodejs/.wh..wh..opq',FILE)]
        markers = VERIFY['READER_MARKERS'] if role == 'reader' else {2:'app'}
        for index, name in markers.items():
            layers[index] = [entry(name,DIRECTORY,65532),entry(name+'/.wh..wh..opq',FILE,65532)]
        layers[-1] = [entry(key,DIRECTORY,mtime=18 if key=='etc' else 0)
                      for key in sorted(VERIFY['ROOT_DIRS'])]
        layers[-1] += [entry(key+'/.wh..wh..opq',FILE) for key in sorted(VERIFY['ROOT_OPAQUE'])]
        history = [{'created_by':'COPY # buildkit'} for _ in range(length-1)]
        history.append({'created_by':'RUN '+' '.join(argv)+' # buildkit'})
        config = {'rootfs':{'diff_ids':['fixture']*length},'history':history}
        if change:
            change(layers,history)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'image.tar'
            archive(path,layers)
            return VERIFY['layer_inventory'](path,2,config,json.loads,SAFE_PATH,{},role,{})

    def test_reader_marker_sequence_and_independently_validated_gateway_shape(self):
        self.assertEqual(len(self.replay()[1]),16)
        self.assertEqual(self.replay()[2],[96])
        self.assertEqual(len(self.replay('gateway')[1]),5)
        self.assertEqual(self.replay('gateway')[2],[3])

    def test_whiteouts_cannot_remove_lower_content_or_change_marker_scope(self):
        mutations = (
            ('OPAQUE_HIDES_LOWER_ENTRY',lambda layers,_:layers[0].extend([
                entry('proc',DIRECTORY),entry('proc/lower',FILE)])),
            ('OPAQUE_HIDES_LOWER_ENTRY',lambda layers,_:layers[4].extend([
                entry('app/features',DIRECTORY,65532),
                entry('app/features/shared/bounded-read.mjs',FILE,65532)])),
            ('APP_OPAQUE_SCOPE_OR_METADATA',lambda layers,_:setattr(layers[5][1][0],'uid',0)),
            ('ROLE_WHITEOUT_TYPE',lambda layers,_:layers[6].append(entry('app/.wh.foo',FILE,65532))),
            ('READER_DIAGNOSTIC_SHAPE_CHANGED',lambda layers,_:layers[5].pop()),
        )
        for label, change in mutations:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError,label):
                self.replay(change=change)

    def test_root_scope_and_metadata_stay_tied_to_final_recipe_step(self):
        mutations = (
            ('ROLE_LAYER_PATH_SCOPE',lambda layers,_:layers[-1].append(entry('tmp',DIRECTORY))),
            ('ROLE_LAYER_PATH_SCOPE',lambda layers,_:layers[95].append(entry('etc',DIRECTORY,mtime=18))),
            ('INHERITED_DIRECTORY_METADATA_CHANGED',lambda layers,_:setattr(layers[-1][1][0],'mtime',22)),
            ('ROOT_DIRECTORY_METADATA',lambda layers,_:setattr(layers[-1][0][0],'mode',0o777)),
            ('FINAL_LAYER_NOT_SIGNED_IMPORT_CHECK',lambda _,history:history[-1].update(created_by='RUN unexpected')),
        )
        for label, change in mutations:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError,label):
                self.replay(change=change)
        with self.assertRaisesRegex(ValueError,'BASE_FILES_CHANGED'):
            VERIFY['inherited_inventory']({'etc/passwd':('sha256','changed')},
                                          {'etc/passwd':('sha256','expected')})


class ConsolidatedPipeline(unittest.TestCase):
    def fixture(self, target, role, variant):
        helper = runpy.run_path(str(SCRIPTS/'step05-a3v-post-build.py'))
        policy = runpy.run_path(str(SCRIPTS/'step05-a3v-managed-provenance.py'))
        base = runpy.run_path(str(SCRIPTS/'step05-v2-verify-built-base.py'))
        collector = runpy.run_path(str(SCRIPTS/'step05-v2-collect-final-base.py'))
        reconciler = runpy.run_path(str(SCRIPTS/'step05-v2-reconcile-final-base.py'))
        request = json.loads((SCRIPTS.parent/'deployment/four-role/v2-four-role-private-off-build.request.json').read_bytes())
        closure = json.loads((SCRIPTS.parent/'deployment/four-role/v2-custom-base-closure.json').read_bytes())
        argv, _, _, _ = VERIFY['role_recipe'](role)
        count, changed_at = VERIFY['ETC_FINAL'][role]
        original_meta = VERIFY['ETC_LOWER'][3]
        context_bytes = VERIFY['encoded']({'role':role,'fixture':True})
        source_step = next(step for step in request['steps'] if step['id']=='v2-prepare-'+role)
        source_step['script'] = re.sub(r"(assert.equal\(hash\(bytes\),')[0-9a-f]{64}",
                                       lambda match:match[1]+VERIFY['sha'](context_bytes),source_step['script'])
        base_file = b'digest-bound inherited test file'
        layers = [[] for _ in range(count+1)]
        layers[0] = [entry('etc',DIRECTORY,mtime=original_meta),entry('etc/passwd',FILE,data=base_file)]
        layers[1] = [entry('nodejs',DIRECTORY),entry('nodejs/.wh..wh..opq',FILE)]
        markers = VERIFY['READER_MARKERS'] if role=='reader' else {2:'app',90:'app/deployment'}
        for index,name in markers.items():
            layers[index] = [entry(name,DIRECTORY,65532),entry(name+'/.wh..wh..opq',FILE,65532)]
        context_path = 'app/deployment/four-role/source-provenance.json'
        layers[94] = [entry(context_path,FILE,65532,data=context_bytes)]
        final_time = changed_at + (variant=='timestamp')
        layers[-1] = [entry(name,DIRECTORY,mtime=final_time if name=='etc' else 0)
                      for name in sorted(VERIFY['ROOT_DIRS'])]
        layers[-1] += [entry(name+'/.wh..wh..opq',FILE) for name in sorted(VERIFY['ROOT_OPAQUE'])]
        if variant=='scope':
            layers[-1].append(entry('tmp',DIRECTORY))
        payloads = []
        for entries in layers:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w') as archive_file:
                tar_entries(archive_file,entries)
            payloads.append(stream.getvalue())
        diff_ids = ['sha256:'+VERIFY['sha'](raw) for raw in payloads]
        layer_descriptors = [{'digest':value} for value in diff_ids]
        inherited = {'Env':['SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt']}
        base_manifest = {'layers':layer_descriptors[:2]}
        base_config = {'config':inherited,'rootfs':{'diff_ids':diff_ids[:2]}}
        config = {'architecture':'amd64','os':'linux','rootfs':{'diff_ids':diff_ids},
                  'config':{'Env':inherited['Env']+['NODE_ENV=production','OLDX_H2AH_ENABLED=false'],
                            'Cmd':['functions/staging-marketplace/four-role/'+role+'.mjs'],
                            'Entrypoint':['/nodejs/bin/node'],'User':'65532:65532',
                            'ExposedPorts':{'8080/tcp':{}},'StopSignal':'SIGTERM','WorkingDir':'/app'},
                  'history':[{'created_by':'COPY fixture'} for _ in range(count)]
                            +[{'created_by':'RUN '+' '.join(argv)+' # buildkit'}]}
        config_raw = VERIFY['encoded'](config)
        config_id = 'sha256:'+VERIFY['sha'](config_raw)
        manifest = VERIFY['encoded']({'schemaVersion':2,'mediaType':'fixture',
            'layers':layer_descriptors,'config':{'digest':config_id,'size':len(config_raw)}})
        digest = 'sha256:'+VERIFY['sha'](manifest)
        reference = 'local/fixture-'+role+'@'+digest
        names = [f'{i}.tar' for i in range(len(layers))]
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w') as outer:
            members = [('manifest.json',VERIFY['encoded']([{'Config':'config.json','Layers':names}])),
                       ('config.json',config_raw),*zip(names,payloads)]
            tar_entries(outer,[entry(name,FILE,data=data) for name,data in members])
        frozen = {'etc/passwd':('sha256',VERIFY['sha'](base_file))}
        pkg = closure['packages']['libc6']
        proof = {'files':[{'path':'/etc/passwd','kind':'sha256','value':frozen['etc/passwd'][1],'source':'libc6'}],
                 'packages':{'libc6':{'architecture':pkg['Architecture'],'source':'glibc',
                    'sourceVersion':pkg['Version'],'version':pkg['Version'],'debSha256':pkg['SHA256']}}}
        db_time = datetime.now(timezone.utc) - timedelta(hours=49 if variant=='stale' else 0)
        db = {'built':db_time.isoformat(),'schemaVersion':'v6.1.10','valid':True}
        calls = []

        def capture(argv, env, timeout=30):
            if 'inspect' in argv:
                return VERIFY['encoded']([{'RepoDigests':[reference],'Id':config_id,'Os':'linux','Architecture':'amd64'}])
            self.assertEqual(argv[:2],['mock-nonroot','/usr/bin/test'])
            self.assertTrue(Path(argv[-1]).stat().st_mode & 0o040)
            return b''

        def docker_save(argv, stdout, **kwargs):
            self.assertEqual(argv[-3:],['image','save',reference])
            stdout.write(stream.getvalue())
            return SimpleNamespace(returncode=0)

        def evidence(argv, env, path, timeout):
            self.assertEqual(argv[0],'mock-nonroot')
            calls.append(path.name)
            if path.name=='syft.json':
                metadata = {'userInput':argv[5],'imageID':config_id,'os':'linux','architecture':'amd64'}
                if variant=='source':
                    metadata['imageID']='sha256:'+'0'*64
                files = {'/etc/passwd':frozen['etc/passwd'][1],
                         '/'+context_path:VERIFY['sha'](context_bytes)}
                if variant in ('source','coverage'):
                    del files['/etc/passwd']
                data = {'source':{'type':'image','metadata':metadata},'descriptor':{'name':'syft','version':'1.57.1'},
                        'distro':{},'artifacts':[{'id':'fixture','type':'npm','name':'fixture','version':'1.0.0'}],
                        'files':[{'location':{'path':name},'digests':[{'algorithm':'sha256','value':value}]}
                                 for name,value in files.items()]}
            else:
                self.assertEqual(path.name,'grype.json')
                source = Path(argv[2].split(':',1)[1])
                sbom = json.loads(source.read_bytes())
                self.assertEqual(len([item for item in sbom['artifacts'] if item['name']=='libc6']),1)
                settings = dict.fromkeys(('only-fixed','only-notfixed','ignore-wontfix','vex-documents','vex-add'),False)
                settings['ignore'] = []
                data = {'source':{'type':'image','target':sbom['source']['metadata']},
                        'distro':{'name':'debian','version':'13'},'matches':[],
                        'descriptor':{'name':'grype','version':'0.122.1','configuration':settings,'db':{'status':db}}}
                if variant=='grype':
                    data['source']['target']['imageID']='sha256:'+'0'*64
                if variant=='high':
                    data['matches']=[{'vulnerability':{'severity':'High'}}]
            raw = VERIFY['encoded'](data)
            helper['save'](path,raw)
            return raw

        def relocated_archive_input(p,sbom,reference,config,record,archive_sha):
            # The managed test sandbox only writes /tmp. Exercise the real binder
            # with the identical fixture relocated to the production path shape.
            payload = json.loads(sbom)
            original = payload['source']['metadata']['userInput']
            self.assertEqual(original,record['sourcePath'])
            canonical = '/var/tmp/'+Path(original).parent.name+'/image.tar'
            payload['source']['metadata']['userInput'] = canonical
            raw = VERIFY['encoded'](payload)
            base['archive_scan_input'](p,raw,reference,config,
                                       {**record,'sourcePath':canonical,'sbomSha256':VERIFY['sha'](raw)},archive_sha)
            return original

        ctx = {'h':{**helper,'capture':capture,'evidence_call':evidence},'p':policy,
               'v':{**base,'archive_scan_input':relocated_archive_input},'c':collector,
               'reconciler':reconciler,'base_proof':proof,'base_files':frozen,'base_manifest':base_manifest,
               'base_config':base_config,'closure':closure,'request':request,'env':{},'scan_env':{},
               'run':['mock-nonroot'],'user':SimpleNamespace(pw_gid=os.getgid()),'tools':target,
               'db':db,'db_identity':helper['db_metadata'](db,datetime.now(timezone.utc))}
        previous_mask = os.umask(0o077)
        self.addCleanup(os.umask,previous_mask)
        original_temp = tempfile.TemporaryDirectory
        def workspace_temp(*,prefix,dir):
            self.assertEqual(dir,'/var/tmp')
            return original_temp(prefix=prefix,dir=target)
        with (ExitStack() as stack, patch('os.chown'), patch('subprocess.run',side_effect=docker_save),
              patch('tempfile.TemporaryDirectory',side_effect=workspace_temp)):
            prepared = VERIFY['prepare_inventory'](stack,role,reference,digest,manifest,ctx,retained_config=config_raw)
            result = VERIFY['finish_inventory_and_scan'](prepared,ctx,target)
        return result,calls

    def test_four_role_archives_through_inventory_sbom_and_grype(self):
        for role in VERIFY['ORDER']:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as temp:
                result,calls = self.fixture(Path(temp),role,'ok')
                self.assertEqual(calls,['syft.json','grype.json'])
                self.assertEqual(result['acceptanceBlockers'],[])
                self.assertTrue((Path(temp)/'grype-verified.json').is_file())

    def test_negative_artifacts_and_scans_fail_closed(self):
        expected = {'timestamp':('layers',[]),'scope':('layers',[]),
                    'source':('sbomIdentity',['syft.json']),'coverage':('fileCoverage',['syft.json'])}
        for variant,(stage,scans) in expected.items():
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                result,calls = self.fixture(Path(temp),'reader',variant)
                self.assertIn(stage,result['blockers'])
                self.assertEqual(calls,scans)
                if variant=='source':
                    self.assertIn('fileCoverage',result['blockers'])
        with tempfile.TemporaryDirectory() as temp, self.assertRaisesRegex(ValueError,'GRYPE_SOURCE_BINDING'):
            self.fixture(Path(temp),'reader','grype')
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'GRYPE_DB_EXPIRED'):
                self.fixture(Path(temp),'reader','stale')
            self.assertFalse((Path(temp)/'grype.json').exists())
            self.assertTrue((Path(temp)/'sbom-verified.json').exists())
        with tempfile.TemporaryDirectory() as temp:
            result,_ = self.fixture(Path(temp),'reader','high')
            self.assertEqual(result['acceptanceBlockers'],['FINDINGS_REQUIRE_EXACT_DISPOSITION'])

    def test_symlink_component_escape_that_lexical_normalization_misses(self):
        escape = {'app/a/pivot':('symlink','../safe'),'app/safe':('symlink','inside'),
                  'app/a/link':('symlink','pivot/../../etc/passwd')}
        with self.assertRaisesRegex(ValueError,'ROLE_LINK_ESCAPE'):
            VERIFY['verify_role_links'](escape)
        VERIFY['verify_role_links']({'app/bin/cmd':('symlink','../node_modules/cmd.js')})


if __name__ == '__main__':
    unittest.main()
