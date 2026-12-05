import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {copyFile,mkdir,readFile,writeFile} from 'node:fs/promises';
import {basename,join} from 'node:path';

const [context,packetPin,workerSourcePin]=process.argv.slice(2);
const root='/workspace';
const asset='deployment/four-role/';
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const read=name=>readFile(join(root,name));
const packetBytes=await read(asset+'v2-custom-base-build-proposal.json');
assert.equal(hash(packetBytes),packetPin);
assert.equal(hash(await read(asset+'v2-custom-base-stage-inputs.mjs')),workerSourcePin);
const packet=JSON.parse(packetBytes);
for(const [path,pin]of Object.entries(packet.inputs))assert.equal(hash(await read(path)),pin);
const lock=JSON.parse(await read(asset+'v2-custom-base-closure.json'));
const debRepos={stable:'https://deb.debian.org/debian/',security:'https://deb.debian.org/debian-security/'};
const materials=Object.values(lock.packages).map(pkg=>({
 name:basename(pkg.Filename),url:new URL(pkg.Filename,debRepos[pkg.index]),pin:pkg.SHA256,size:Number(pkg.Size),
}));
materials.push({name:lock.node.sourcePath,url:new URL(lock.node.sourcePath,lock.node.release),pin:lock.node.sha256});
assert.equal(new Set(materials.map(m=>m.name)).size,materials.length);
const inputs=join(context,'inputs');
await mkdir(context);
await mkdir(inputs);
for(const [source,dest]of [['Dockerfile.v2-custom-base','Dockerfile'],
 ['v2-custom-base-assemble.mjs','v2-custom-base-assemble.mjs'],['v2-custom-base-closure.json','v2-custom-base-closure.json']]){
 await copyFile(join(root,asset,source),join(context,dest));
}
const deadline=Date.now()+480000;
for(const material of materials){
 assert.ok(['deb.debian.org','nodejs.org'].includes(material.url.hostname));
 assert.equal(material.url.protocol,'https:');
 assert.ok(Date.now()<deadline);
 const response=await fetch(material.url,{redirect:'error',signal:AbortSignal.timeout(Math.min(20000,deadline-Date.now()))});
 assert.equal(response.status,200);
 assert.ok(response.body);
 const chunks=[];
 let size=0;
 for await(const chunk of response.body){
  size+=chunk.byteLength;
  assert.ok(size<=(material.size??96*1024*1024));
  chunks.push(chunk);
 }
 if(material.size!==undefined)assert.equal(size,material.size);
 const bytes=Buffer.concat(chunks);
 assert.equal(hash(bytes),material.pin);
 await writeFile(join(inputs,material.name),bytes,{flag:'wx',mode:0o600});
}
const manifest=materials.map(({name,pin})=>[name,pin]).sort(([a],[b])=>a<b?-1:a>b?1:0);
const receipt=JSON.stringify({packetSha256:packetPin,materials:Object.fromEntries(manifest)})+'\n';
await writeFile(join(context,'materials.json'),receipt,{flag:'wx'});
console.log('V2_BASE_MATERIALS_SHA256='+hash(receipt));
