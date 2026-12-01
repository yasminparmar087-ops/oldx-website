// Focused source-only regression for the A2I Mediator import-gate entrypoint.
// Run independently; this never calls Docker, npm, Cloud, previous stages or live cleanup.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile} from 'node:fs/promises';

const roles=['mediator','gateway','backend','reader'];
const checker='scripts/step05-four-role-image-import-check.mjs';

for(const role of roles){
 test(role+': application COPY keeps read-only but traversable mode for nonroot', async()=>{
  const docker=await readFile(new URL('../deployment/four-role/Dockerfile.'+role,import.meta.url),'utf8');
  const copies=docker.split(/\r?\n/).filter(line=>line.startsWith('COPY --chown=65532:65532'));
  assert.ok(copies.length>=80,'expected complete role closure, not an abbreviated fixture');
  for(const line of copies){
   assert.match(line,/^COPY --chown=65532:65532 --chmod=0555 \[/);
   assert.doesNotMatch(line,/--chmod=0444/);
  }
  assert.equal((0o555 & 0o222),0,'read-only: no write permission for any user');
  assert.notEqual((0o555 & 0o111),0,'directories are traversable under same COPY mode');
 });

 test(role+': exact checker is allowed, copied before nonroot offline gate',async()=>{
  const docker=await readFile(new URL('../deployment/four-role/Dockerfile.'+role,import.meta.url),'utf8');
  const ignore=await readFile(new URL('../deployment/four-role/Dockerfile.'+role+'.dockerignore',import.meta.url),'utf8');
  const lines=docker.split(/\r?\n/);
  const copyLine=lines.findIndex(line=>line.includes('COPY --chown=65532:65532 --chmod=0555')&&
   line.includes('["'+checker+'","/app/'+checker+'"]'));
  const userLine=lines.findIndex(line=>line==='USER 65532:65532');
  const runLine=lines.findIndex(line=>line==='RUN --network=none ["/nodejs/bin/node", "'+checker+'", "'+role+'"]');
  assert.ok(copyLine>0&&userLine>copyLine&&runLine>userLine,'COPY -> nonroot -> no-network RUN order');
  assert.ok(lines.indexOf('WORKDIR /app')>=0&&lines.indexOf('WORKDIR /app')<copyLine);
  assert.ok(ignore.split(/\r?\n/).includes('!'+checker),'checker included in dockerignore whitelist');
 });
}

test('shared source audit requires the identical traversable immutable COPY mode',async()=>{
 const audit=await readFile(new URL('./step05-four-role-source-audit.mjs',import.meta.url),'utf8');
 assert.match(audit,/copy\.line\.includes\('--chmod=0555'\)/);
 assert.doesNotMatch(audit,/copy\.line\.includes\('--chmod=0444'\)/);
});
