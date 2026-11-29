import test from 'node:test';import assert from 'node:assert/strict';
import {classifyHistoricLog} from './step05-four-role-existing-log.mjs';
import {boundedCommand,commandFailure,verifyContainer,verifyOffProbe,primaryWithCleanup} from './step05-four-role-candidate-support.mjs';
import {parseApproval} from './step05-four-role-candidate-once.mjs';
import {createFourRoleServer,closeFourRoleServer} from '../functions/staging-marketplace/four-role/server.mjs';
import {request} from 'node:http';import {once} from 'node:events';
test('future runner is hard OFF with missing or partial approval',()=>{
 for(const args of [[],['--execute-local-candidates-once'],['--execute-local-candidates-once','--approve-pinned-base-and-locked-npm-reads','--expected-revision','bad']])assert.throws(()=>parseApproval(args));
 assert.equal(parseApproval(['--execute-local-candidates-once','--approve-pinned-base-and-locked-npm-reads','--expected-revision','a'.repeat(40)]),'a'.repeat(40));
});
test('actual candidate CLI without approval exits before any operation',async()=>{
 const result=await boundedCommand(process.execPath,['scripts/step05-four-role-candidate-once.mjs'],{timeout:3000});
 assert.equal(result.code,1);const report=JSON.parse(result.stdout);assert.equal(report.code,'DEFAULT_OFF_OWNER_APPROVAL_REQUIRED');assert.equal(result.stderr,'');
});
test('existing log only emits an exact repo-public module',()=>{
 assert.deepEqual(classifyHistoricLog("Error: Cannot find module '/app/functions/public.mjs'",['functions/public.mjs'],[]),{category:'SOURCE',specifier:'functions/public.mjs'});
});
test('existing log rejects private paths, tokens and unknown/ambiguous specifiers',()=>{
 for(const text of ["Cannot find module '/root/private/token'", "Cannot find module 'secret-token'", "Cannot find module '/app/functions/not-public.mjs'", "Cannot find module '/app/functions/a.mjs' Cannot find module 'firebase-admin'"])
  assert.deepEqual(classifyHistoricLog(text,['functions/a.mjs'],['firebase-admin']),{category:'REDACTED_UNKNOWN'});
});
test('existing log emits only an exact locked public package root',()=>{
 assert.deepEqual(classifyHistoricLog("Cannot find package 'firebase-admin'",[],['firebase-admin']),{category:'PACKAGE',specifier:'firebase-admin'});
 assert.deepEqual(classifyHistoricLog("Cannot find module 'firebase-admin/private/token'",[],['firebase-admin']),{category:'REDACTED_UNKNOWN'});
});
const state=()=>({Id:'a'.repeat(64),Image:'sha256:'+'b'.repeat(64),Config:{User:'65532:65532',Env:['OLDX_H2AH_ENABLED=false'],Labels:{'oldx.repair.attempt':'attempt','oldx.repair.role':'reader'}},
 HostConfig:{NetworkMode:'none',ReadonlyRootfs:true,PortBindings:null,Binds:null,PidsLimit:128,Memory:805306368,MemorySwap:805306368,NanoCpus:1000000000,CapDrop:['ALL'],SecurityOpt:['no-new-privileges:true']},Mounts:[]});
const expected={id:'a'.repeat(64),image:'sha256:'+'b'.repeat(64),attempt:'attempt',role:'reader'};
test('container ownership and exact image ID required before cleanup',()=>{
 assert.equal(verifyContainer(state(),expected).Id,expected.id);
 for(const [key,value]of [['id','c'.repeat(64)],['image','sha256:'+'c'.repeat(64)],['attempt','other'],['role','backend']])assert.throws(()=>verifyContainer(state(),{...expected,[key]:value}),/OWNERSHIP/);
});
test('network/read-only/nonroot/resource isolation cannot silently weaken',()=>{
 for(const [key,value]of [['NetworkMode','bridge'],['ReadonlyRootfs',false],['Memory',0],['MemorySwap',-1],['NanoCpus',0],['PidsLimit',0],['PortBindings',{'8080/tcp':[]}],['Binds',['/root:/run']]]){
  const changed=state();changed.HostConfig[key]=value;assert.throws(()=>verifyContainer(changed,expected),/ISOLATION/);
 }
 const changed=state();changed.Config.User='0';assert.throws(()=>verifyContainer(changed,expected),/ISOLATION/);
});
test('OFF probe cannot accept a ready Product API or wrong role/runtime',()=>{
 const probe={role:'reader',health:200,product:503,state:'OFF',uid:65532,node:24};verifyOffProbe(probe,'reader');
 for(const [key,value]of [['health',503],['product',200],['state','BOUND'],['uid',0],['node',26],['role','gateway']])assert.throws(()=>verifyOffProbe({...probe,[key]:value},'reader'));
});
test('cleanup UNKNOWN never masks the primary failure',()=>{
 assert.deepEqual(primaryWithCleanup('MAIN_EXIT_BEFORE_PROBE','UNKNOWN'),{primaryFailure:'MAIN_EXIT_BEFORE_PROBE',cleanup:'UNKNOWN'});
 assert.equal(primaryWithCleanup(null,'UNKNOWN').primaryFailure,'CLEANUP_UNKNOWN');
});
test('bounded command preserves actual early process exit separately from timeout',async()=>{
 const result=await boundedCommand(process.execPath,['-e','process.exit(7)'],{timeout:3000});assert.equal(result.code,7);assert.equal(commandFailure(result,'IMPORT'),'IMPORT_EXIT_NONZERO');assert.equal(result.timedOut,false);
});
test('bounded command timeout is distinct from output overflow',async()=>{
 const result=await boundedCommand(process.execPath,['-e','setInterval(()=>{},1000)'],{timeout:100});assert.equal(result.timedOut,true);assert.equal(result.overflow,false);assert.equal(commandFailure(result,'PROBE'),'PROBE_TIMEOUT');
});
test('bounded command caps excessive output without calling it timeout',async()=>{
 const result=await boundedCommand(process.execPath,['-e',"process.stdout.write('x'.repeat(65536))"],{timeout:3000,limit:128});assert.equal(result.overflow,true);assert.equal(result.timedOut,false);assert.equal(commandFailure(result,'PROBE'),'PROBE_OUTPUT_OVERFLOW');
});
test('bound runtime retains valid dispatch and rejects oversized input before dispatch',async()=>{
 let calls=0;const runtime={ready:true,isBound:()=>true,origin:'https://private.invalid',fetch:async()=>{calls++;return new Response(null,{status:204});}};
 const server=createFourRoleServer({role:'backend',runtime});server.listen(0,'127.0.0.1');await once(server,'listening');
 const post=bytes=>new Promise((resolve,reject)=>{
  const req=request({hostname:'127.0.0.1',port:server.address().port,path:'/api/products',method:'POST',agent:false},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));});req.on('error',reject);req.end(Buffer.alloc(bytes));
 });
 try{assert.equal(await post(32),204);assert.equal(calls,1);assert.equal(await post(32769),503);assert.equal(calls,1);}finally{await closeFourRoleServer(server,runtime);}
});
