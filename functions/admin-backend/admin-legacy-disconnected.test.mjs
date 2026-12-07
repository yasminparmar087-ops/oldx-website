import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
const read=path=>readFile(new URL(path,import.meta.url),'utf8');

test('Admin workspace disconnects legacy reads, role assertions and destructive browser mutations',async()=>{
 const [source,workspace]=await Promise.all([read('../../admin.html'),read('../../features/admin/workspace.mjs')]);
 for(const text of [source,workspace]){
  assert.doesNotMatch(text,/firebase-firestore|firebase\.firestore|\bdb\.collection|\.delete\(/);
  assert.doesNotMatch(text,/AUTHORIZED_ADMIN_UID|openForensicModal|deleteAdminAd|fetchAllAdminData/);
 }
 assert.match(source,/id="adminBackendStatus" role="status"/);
 assert.match(source,/id="statTotalAds">—</);
 assert.match(source,/disabled>Review removal</);
 assert.match(source,/disabled>Send notification</);
 assert.match(workspace,/auth\?\.app\?\.options\?\.projectId==='oldx-staging'/);
});
