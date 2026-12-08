import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,cp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';import {resolve,dirname} from 'node:path';import {fileURLToPath} from 'node:url';
import {fork,execFile} from 'node:child_process';import {promisify} from 'node:util';import {once} from 'node:events';
import {request} from 'node:http';
import {auditFourRoles,collectModuleGraph,dynamicImports} from './step05-four-role-source-audit.mjs';
import {prepareCandidateContext,materializeApp} from './step05-four-role-packaging.mjs';
import {auditProductionTree} from './step05-four-role-package-tree.mjs';
import {createFourRoleServer,closeFourRoleServer} from '../functions/staging-marketplace/four-role/server.mjs';
import {ROLES,BUILD_CHECKS,entrypoint} from './step05-four-role-package-policy.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..'),run=promisify(execFile);
const temp=await mkdtemp(resolve(tmpdir(),'bajuto-four-role-test-'));
const guard=resolve(root,'scripts/step05-four-role-offline-guard.mjs');
const matrix=[];
const call=(port,path,method='GET')=>new Promise((resolve,reject)=>{
 const req=request({host:'127.0.0.1',port,path,method,agent:false},res=>{
  let body='';res.on('data',b=>body+=b);res.on('end',()=>resolve({status:res.statusCode,body,headers:res.headers}));
 });req.on('error',reject);req.setTimeout(3000,()=>req.destroy(Error('TEST_HTTP_TIMEOUT')));req.end();
});
test('four-role actual V8 graph + exact COPY/ignore/lock/image policy',async()=>{
 const report=await auditFourRoles({root});assert.equal(report.passed,true,JSON.stringify(report.matrix.map(x=>[x.role,x.errors])));
 for(const role of report.matrix){
  assert.equal(role.sourceImports,85);
  assert.equal(role.copyInputs,88+BUILD_CHECKS.length+1);
  assert.ok(role.sourceFiles.some(({file})=>file==='features/stores/marketing-consent.mjs'));
 }
});
test('aggregate every missing relative import, side effect and re-export',async()=>{
 const fixture=resolve(temp,'missing');const file=resolve(fixture,entrypoint('mediator'));await mkdir(dirname(file),{recursive:true});
 await writeFile(file,"import './missing-a.mjs';export * from './missing-b.mjs';import('./missing-c.mjs');");
 const graph=await collectModuleGraph(fixture,'mediator');assert.equal(graph.errors.filter(x=>x.code==='MISSING_OR_UNSAFE_SOURCE').length,3);
});
test('exact Linux case resolution rejects mismatched path',async()=>{
 const fixture=resolve(temp,'case');const file=resolve(fixture,entrypoint('reader'));await mkdir(dirname(file),{recursive:true});
 await writeFile(file,"import './case.mjs';");await writeFile(resolve(dirname(file),'Case.mjs'),'export const ok=true;');
 assert.ok((await collectModuleGraph(fixture,'reader')).errors.some(x=>x.code==='MISSING_OR_UNSAFE_SOURCE'));
});
test('native linker detects missing named exports',async()=>{
 const fixture=resolve(temp,'exports');const file=resolve(fixture,entrypoint('gateway'));await mkdir(dirname(file),{recursive:true});
 await writeFile(file,"import {missing} from './valid.mjs';");await writeFile(resolve(dirname(file),'valid.mjs'),'export const ok=true;');
 assert.ok((await collectModuleGraph(fixture,'gateway')).errors.some(x=>x.code==='NODE_LINK_OR_EXPORT_FAILURE'));
});
test('dynamic literals, comments, computed and template imports fail safely',()=>{
 assert.deepEqual(dynamicImports("/* import('fake') */ import('./a'+'.mjs'); import(name);" ).map(x=>x.specifier),['./a.mjs',null]);
 assert.equal(dynamicImports('`prefix ${import(name)}`')[0].specifier,null);
 assert.equal(dynamicImports("eval('hidden')")[0].specifier,null);
});
test('packaged dependency failures aggregate absent/version/export errors',async()=>{
 const fixture=resolve(temp,'bad-packages');await mkdir(fixture);
 await writeFile(resolve(fixture,'package-lock.json'),JSON.stringify({packages:{'':{dependencies:{a:'1.0.0',b:'1.0.0',c:'1.0.0'}},'node_modules/a':{version:'1.0.0'},'node_modules/b':{version:'1.0.0'},'node_modules/c':{version:'1.0.0'}}}));
 for(const name of ['b','c']){await mkdir(resolve(fixture,'node_modules',name),{recursive:true});await writeFile(resolve(fixture,'node_modules',name,'package.json'),JSON.stringify({version:name==='b'?'2.0.0':'1.0.0',exports:'./missing.js'}));}
 const report=await auditProductionTree({root:fixture});assert.equal(report.errors.length,4);
});
for(const role of ROLES){
 test(role+': prepared Docker destinations, actual Node24 source and production SDK imports',async()=>{
  const context=resolve(temp,role+'-context'),app=resolve(temp,role+'-app');
  await prepareCandidateContext({root,role,target:context,sourceRevision:'8c9f3bbd90fec3ee06d08da1decb2ee6b0c29fb2'});
  await materializeApp({context,role,target:app});
  if(['mediator','backend'].includes(role)){
   if(!process.env.OLDX_OFFLINE_DEPENDENCY_ROOT)throw Error('EXPLICIT_ISOLATED_OFFLINE_DEPENDENCY_TREE_REQUIRED');
   await cp(resolve(process.env.OLDX_OFFLINE_DEPENDENCY_ROOT,role,'node_modules'),resolve(app,'node_modules'),{recursive:true});
  }
  const packages=await auditProductionTree({root:app});assert.equal(packages.passed,true,JSON.stringify(packages.errors));
  const {stdout}=await run(process.execPath,['--import',guard,resolve(app,'scripts/step05-four-role-image-import-check.mjs'),role],{cwd:app,timeout:30000,maxBuffer:65536,env:{PATH:process.env.PATH,HOME:temp,NODE_ENV:'production',OLDX_H2AH_ENABLED:'false'}});
  const report=JSON.parse(stdout);assert.equal(report.passed,true);matrix.push({role,imports:report.sourceImports,sdkImports:report.packageImports,productionPackages:packages.checked});
 });
 test(role+': real entrypoint OFF health200/Product503, no side effects, SIGTERM',async()=>{
  const app=resolve(temp,role+'-app');
  const child=fork(resolve(app,entrypoint(role)),[],{cwd:app,execArgv:['--import',guard],stdio:['ignore','pipe','pipe','ipc'],
   env:{PATH:process.env.PATH,HOME:temp,NODE_ENV:'production',PORT:'0',OLDX_H2AH_ENABLED:'false',GOOGLE_APPLICATION_CREDENTIALS:'forbidden-off-test'}});
  let output='';child.stdout.on('data',b=>output+=b);child.stderr.on('data',b=>output+=b);
  let exited;const exit=once(child,'exit').then(value=>(exited=value,value));
  try{
   const listening=await Promise.race([once(child,'message').then(([x])=>x),exit.then(()=>{throw Error('EARLY_SOURCE_EXIT');}),new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('SOURCE_START_TIMEOUT')),7000);timer.unref();})]);
   assert.equal(listening.role,role);const health=await call(listening.port,'/healthz');assert.equal(health.status,200);assert.equal(JSON.parse(health.body).state,'OFF');
   assert.equal((await call(listening.port,'/api/products','POST')).status,503);assert.equal((await call(listening.port,'/api/products?spoof=1','POST')).status,503);
   child.kill('SIGTERM');const result=await Promise.race([exit,new Promise((_,reject)=>{const timer=setTimeout(()=>reject(Error('SOURCE_SHUTDOWN_TIMEOUT')),6000);timer.unref();})]);
   assert.deepEqual(result,[0,null]);assert.equal(output,'');
  }finally{if(!exited){child.kill('SIGKILL');await exit;}}
 });
}
for(const [name,runtime]of [['absent',{ready:true}],['throwing',{ready:true,isBound(){throw Error('untrusted');}}],['nonboolean',{ready:true,isBound(){return 'true';}}]]){
 test('server rejects '+name+' independent binding proof',async()=>{
  let dispatch=0;runtime.fetch=async()=>{dispatch++;return new Response('BAD');};const server=createFourRoleServer({role:'backend',runtime});
  server.listen(0,'127.0.0.1');await once(server,'listening');
  try{assert.equal(JSON.parse((await call(server.address().port,'/healthz')).body).state,'OFF');assert.equal((await call(server.address().port,'/api/products','POST')).status,503);assert.equal(dispatch,0);}
  finally{await closeFourRoleServer(server,runtime);}
 });
}
test('bounded shutdown includes runtime.close rejection',async()=>{
 const server=createFourRoleServer({role:'reader'});server.listen(0,'127.0.0.1');await once(server,'listening');
 assert.deepEqual(await closeFourRoleServer(server,{close:async()=>{throw Error('private');}}),{status:'UNKNOWN',reason:'RUNTIME_OR_SERVER_CLOSE_FAILED'});
});
test('bounded shutdown includes hung runtime.close',async()=>{
 const server=createFourRoleServer({role:'reader'});server.listen(0,'127.0.0.1');await once(server,'listening');
 assert.deepEqual(await closeFourRoleServer(server,{close:()=>new Promise(()=>{})},{timeoutMs:30}),{status:'UNKNOWN',reason:'SHUTDOWN_TIMEOUT'});
});
test('offline guard rejects outbound requests and credential reads',async()=>{
 const {stdout}=await run(process.execPath,['--import',guard,'--input-type=module','-e',"import fs from 'node:fs';import net from 'node:net';let n=0;for(const f of [()=>net.connect(443,'example.com'),()=>fs.readFileSync('/run/oldx/config/runtime.json'),()=>fetch('https://example.com')])try{f()}catch{n++}console.log(n);"],{timeout:5000});assert.equal(stdout.trim(),'3');
});
test('aggregate context/ignore/lock/export failures across every role, without first-error stop',async()=>{
 const fixture=resolve(temp,'bad-context');await mkdir(fixture);
 for(const role of ROLES)await cp(resolve(temp,role+'-context'),fixture,{recursive:true,force:true});
 const base=resolve(fixture,'deployment/four-role');
 const docker=resolve(base,'Dockerfile.mediator');await writeFile(docker,(await readFile(docker,'utf8')).replace('/app/functions/staging-marketplace/four-role/protocol.mjs','/app/wrong/protocol.mjs'));
 const ignore=resolve(base,'Dockerfile.mediator.dockerignore');await writeFile(ignore,(await readFile(ignore,'utf8')).replace('!scripts/bounded-json.mjs','!scripts/other.mjs'));
 const lock=resolve(base,'mediator/package-lock.json'),value=JSON.parse(await readFile(lock,'utf8'));value.packages[''].dependencies['firebase-admin']='0.0.0';await writeFile(lock,JSON.stringify(value));
 await rm(resolve(base,'gateway/package.json'));
 const backend=resolve(base,'Dockerfile.backend');await writeFile(backend,(await readFile(backend,'utf8')).replace('ENTRYPOINT ["/nodejs/bin/node"]','ENTRYPOINT ["wrong"]'));
 const report=await auditFourRoles({root:fixture});assert.equal(report.matrix.length,4);
 const mediator=report.matrix.find(x=>x.role==='mediator').errors.map(x=>x.code);
 for(const code of ['IMAGE_MODULE_NOT_COPIED_TO_NODE_PATH','DOCKERIGNORE_MISSING_EXPLICIT_FILE','PACKAGE_LOCK_ROOT_DRIFT'])assert.ok(mediator.includes(code),code);
 assert.equal(report.matrix.find(x=>x.role==='gateway').passed,false);assert.equal(report.matrix.find(x=>x.role==='backend').passed,false);assert.equal(report.matrix.find(x=>x.role==='reader').passed,true);
});
test.after(async()=>{console.log('FOUR_ROLE_SOURCE_MATRIX='+JSON.stringify(matrix));await rm(temp,{recursive:true,force:true});});
