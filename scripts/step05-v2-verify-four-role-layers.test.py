"""Focused archive fixtures for the two confirmed derivative layer gates."""
import io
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


if __name__ == '__main__':
    unittest.main()
