// Focused regression: the A2I exact-builder cleanup must not await a dynamic import
// that statically reimports this executable via A2I-control and session modules.
// No Docker, cleanup marker, historical receipts or cloud actions occur in these tests.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile, mkdtemp, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {parseCleanupArgs} from './step05-stage-a2i-cleanup.mjs';
import {privateStore} from './step05-stage-a2c-session.mjs';

test('A2I cleanup references privateStore by static import, not awaited runtime import', async () => {
 const source = await readFile(new URL('./step05-stage-a2i-cleanup.mjs', import.meta.url), 'utf8');
 assert.match(source, /import \{privateStore\} from '\.\/step05-stage-a2c-session\.mjs';/);
 assert.doesNotMatch(source, /await\s+import\(['"]\.\/step05-stage-a2c-session\.mjs['"]\)/);
 assert.equal(typeof privateStore, 'function');
});

test('A2I cleanup module resolves with A2C session graph and retains approval gate', () => {
 assert.equal(typeof parseCleanupArgs, 'function');
 assert.throws(() => parseCleanupArgs([]), {code: 'A2I_CLEANUP_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED'});
 const revision = 'd3d1132903893df3ebec72c473bb8b5d0651dc13';
 const digest = 'a'.repeat(64);
 assert.deepEqual(parseCleanupArgs([
  '--remove-exact-a2h-builder-once', '--approved-source-sha', revision,
  '--approve-one-nonforce-removal', '--approved-a2h-evidence-sha256', digest
 ]), {review: false, approved: revision, evidenceSha256: digest});
});

test('static privateStore helper remains usable with separate test-only receipt directory', async () => {
 const base = await mkdtemp(join(tmpdir(), 'a2i-static-import-'));
 try {
  const save = await privateStore(join(base, 'receipts'));
  await save('probe', {status: 'TEST_ONLY'}, true);
  const r = JSON.parse(await readFile(join(base, 'receipts', 'probe.json'), 'utf8'));
  assert.deepEqual(r, {status: 'TEST_ONLY'});
 } finally {
  await rm(base, {recursive:true, force:true});
 }
});
