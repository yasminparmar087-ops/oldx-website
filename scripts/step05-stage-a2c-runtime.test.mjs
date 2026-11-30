// Executes the real A2C session/cleanup state machine. Only the Docker transport is synthetic.
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,readFile} from 'node:fs/promises';import {resolve} from 'node:path';import {tmpdir} from 'node:os';
import {A2CSession,privateStore} from './step05-stage-a2c-session.mjs';import {ROLES,entrypoint} from './step05-four-role-package-policy.mjs';
import {SCOPE,MIN_FREE,OLD_PINS} from './step05-stage-a2c-preflight.mjs';
const root=await mkdtemp(resolve(tmpdir(),'oldx-a2c-runtime-')),attempt='2'.repeat(24),revision='a'.repeat(40),id=x=>'sha256:'+x.repeat(64),ok=stdout=>({code:0,timedOut:false,overflow:false,stdout,stderr:''});
const node={major:24,minor:22,patch:3};
function preflight(){return {sourceRevision:revision,contexts:Object.fromEntries(ROLES.map(role=>[role,{context:root,files:84,provenanceSha256:'b'.repeat(64)}])),bases:{runtime:{id:id('b'),node},builder:{id:id('c'),node}},sourceChecks:Object.fromEntries(ROLES.map(role=>[role,{kind:'source',status:'PASS',primaryFailure:null,cleanup:'REMOVED',shutdown:{exit:0,oom:false},result:{role,sourceImports:84,packageImports:({mediator:2,gateway:0,backend:5,reader:0})[role],productionPackages:({mediator:63,gateway:0,backend:178,reader:0})[role],node}}])),storage:{backingDrive:'D',physicalFreeBytes:MIN_FREE},dependencies:{mediator:{exitCode:0,timedOut:false,overflow:false},backend:{exitCode:0,timedOut:false,overflow:false}},proofs:{proofCount:4,historicalOnly:true,parentSha256:'909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1',reservedIds:[...Object.values(OLD_PINS).map(x=>'sha256:'+x),...['d','e','f','0'].map(id)]}};}
async function fixture(options={}){
 const directory=await mkdtemp(resolve(root,'scope-')),persist=await privateStore(directory+'/evidence'),events=[],states=new Map(),builds=[];let serial=0;
 const record={};for(const [i,role]of ROLES.entries())record[role]={Id:id(String(i+5)),Os:'linux',Architecture:'amd64',Config:{User:'65532:65532',WorkingDir:'/app',Entrypoint:['/nodejs/bin/node'],Cmd:[entrypoint(role)],StopSignal:'SIGTERM',Env:['OLDX_H2AH_ENABLED=false'],Labels:{'oldx.repair.attempt':attempt,'oldx.repair.role':role,'oldx.a2c.source':revision}}};
 if(options.aliasBase)record.mediator.Id=id('b');
 const get=key=>[...states.values()].find(s=>s.Id===key||s.Name==='/'+key);
 const transport=async args=>{
  events.push(args[0]+':'+(args[1]??''));const verb=args[0];
  if(verb==='build'){const role=args[args.indexOf('-f')+1].split('.').at(-1);builds.push(role);return options.buildFail===role?{code:1,timedOut:false,overflow:false,stdout:'#9 ERROR: failed',stderr:'Dockerfile.'+role+':101'}:ok('built');}
  if(verb==='image'){const role=args[2].split(':')[0].replace('oldx-a2c-','');return ok(JSON.stringify([record[role]]));}
  if(verb==='create'){
   const image=args.find(x=>/^sha256:/.test(x)),role=args[args.indexOf('--label')+1].split('=')[1];
   const labels={};for(let i=0;i<args.length;i++)if(args[i]==='--label'){const pos=args[i+1].indexOf('=');labels[args[i+1].slice(0,pos)]=args[i+1].slice(pos+1);}
   const actualRole=labels['oldx.repair.role'],base=Object.values(record).find(x=>x.Id===image)?.Config??{};
   const mount=args.includes('--volume')?args[args.indexOf('--volume')+1]:null,nodePath=args.includes('--entrypoint')?args[args.indexOf('--entrypoint')+1]:null;
   const source=mount?.slice(0,-8),cid=(++serial).toString(16).padStart(64,'0');
   const state={Id:cid,Name:'/'+args[args.indexOf('--name')+1],Image:image,Config:{...base,User:'65532:65532',Env:['OLDX_H2AH_ENABLED=false'],Labels:labels,Entrypoint:nodePath?[nodePath]:base.Entrypoint,Cmd:nodePath?args.slice(args.indexOf(image)+1):base.Cmd},
    HostConfig:{NetworkMode:'none',ReadonlyRootfs:true,PortBindings:null,Binds:mount?[mount]:null,PidsLimit:128,Memory:805306368,MemorySwap:805306368,NanoCpus:1000000000,CapDrop:['ALL'],SecurityOpt:['no-new-privileges:true'],RestartPolicy:{Name:'no'},LogConfig:{Type:'local',Config:{'max-size':'1m','max-file':'1',compress:'false'}}},
    Mounts:mount?[{Type:'bind',Source:source,Destination:'/app',RW:options.badMount??false}]:[],State:{Status:'exited',Running:false,Paused:false,Restarting:false,Dead:false,ExitCode:0,OOMKilled:false},role:actualRole,short:!!nodePath,sourceCheck:args.includes('scripts/step05-four-role-image-import-check.mjs')};
   states.set(cid,state);return ok(cid+'\n');
  }
  const state=get(['logs','stop'].includes(verb)?args.at(-1):args[1]);
  if(verb==='inspect'){
   if(!state)return {code:1,timedOut:false,overflow:false,stdout:'',stderr:'Error: No such object: '+args[1]};
   const value=structuredClone(state);delete value.role;delete value.short;
   if(options.ownershipDrift)value.Image=id('9');return ok(JSON.stringify([value]));
  }
  assert.ok(state,'only owned synthetic container');
  if(verb==='start'){state.State.Running=!state.short;state.State.Status=state.short?'exited':'running';return ok(state.Id);}
  if(verb==='wait')return ok('0\n');
  if(verb==='exec'){
   if(options.probeFail){state.State.Running=false;state.State.Status='exited';state.State.ExitCode=1;return {code:137,timedOut:false,overflow:false,stdout:'',stderr:''};}
   return ok(JSON.stringify({role:state.role,health:200,product:503,state:'OFF',uid:65532,node:24}));
  }
  if(verb==='logs'){
   if(options.logsFail)return {code:1,timedOut:false,overflow:false,stdout:'',stderr:'SECRET_LOG_ERROR'};
   if(state.sourceCheck)return ok(JSON.stringify({schema:'oldx.image-import-gate.v2',role:state.role,stage:'COMPLETE',node,code:'PASS',passed:true,sourceImports:84,packageImports:({mediator:2,gateway:0,backend:5,reader:0})[state.role],productionPackages:({mediator:63,gateway:0,backend:178,reader:0})[state.role],failures:[],dependencyFailures:[]}));
   if(state.short)return ok(JSON.stringify({schema:'oldx.a2c.node.v1',node:options.oldNode?'24.11.1':'24.22.3',uid:65532,gid:65532}));
   return ok(options.probeFail?"code: 'MODULE_NOT_FOUND',\nNode.js v24.22.3\n/root/SECRET_PRIVATE":'');
  }
  if(verb==='stop'){const target=get(args.at(-1));target.State.Running=false;target.State.Status='exited';target.State.ExitCode=0;return ok(target.Id);}
  if(verb==='rm'){if(options.removeFail)return {code:1,timedOut:false,overflow:false,stdout:'',stderr:'SECRET_REMOVE_ERROR'};states.delete(state.Id);return ok(state.Id+'\n');}
  throw Error('UNEXPECTED_SYNTHETIC_COMMAND');
 };
 const save=async(name,value,exclusive)=>{events.push('save:'+name);if(options.persistFail&&name==='mediator-runtime')throw Error('synthetic disk failure');return persist(name,value,exclusive);};
 const session=new A2CSession({directory,attempt,revision,command:transport,save}),p=preflight();session.authorizeCandidates(p);session.beforeBuild=async()=>{};
 return {session,p,events,builds,states,directory};
}
test('real session state machine completes four roles with exact owned stop/remove and durable evidence',async()=>{
 const f=await fixture();await f.session.candidates(f.p.contexts);assert.deepEqual(f.builds,ROLES);assert.equal(f.states.size,0);
 for(const role of ROLES){const r=f.session.matrix[role];assert.equal(r.runtime.cleanup,'REMOVED');assert.equal(r.runtime.shutdown.exit,0);assert.equal(r.runtime.probe.product,503);}
 const stop=f.events.findIndex(x=>x==='stop:--time');assert.ok(f.events.indexOf('save:mediator-runtime')<stop);
});
test('real failed canary build claims/builds Mediator only; no runtime and no remaining build',async()=>{const f=await fixture({buildFail:'mediator'});await assert.rejects(f.session.candidates(f.p.contexts));assert.deepEqual(f.builds,['mediator']);assert.equal(f.states.size,0);assert.equal(f.session.matrix.gateway.status,'NOT_ATTEMPTED');});
test('probe137 and main exit1 are separate; exact failure survives successful cleanup',async()=>{const f=await fixture({probeFail:true});await assert.rejects(f.session.candidates(f.p.contexts));const r=f.session.matrix.mediator.runtime;assert.match(r.primaryFailure,/OFF_PROBE_EXIT_NONZERO/);assert.equal(r.probeProcess.exitCode,137);assert.equal(r.main.exit,1);assert.equal(r.main.oom,false);assert.equal(r.cleanup,'REMOVED');assert.deepEqual(r.failureEvidence.codes,['MODULE_NOT_FOUND']);assert.equal(JSON.stringify(r).includes('SECRET'),false);assert.deepEqual(f.builds,['mediator']);});
test('cleanup UNKNOWN prevents remaining roles and retains exact owned resource',async()=>{const f=await fixture({removeFail:true});await assert.rejects(f.session.candidates(f.p.contexts));assert.equal(f.session.matrix.mediator.runtime.cleanup,'UNKNOWN');assert.equal(f.states.size,1);assert.deepEqual(f.builds,['mediator']);});
test('ownership mismatch cannot start, stop or delete an unverified container',async()=>{const f=await fixture({ownershipDrift:true});await assert.rejects(f.session.candidates(f.p.contexts));assert.ok(!f.events.some(x=>/^(start|stop|rm):/.test(x)));assert.equal(f.session.matrix.mediator.runtime.cleanup,'UNKNOWN');});
test('incomplete logs retain container and preserve privacy rather than destructive cleanup',async()=>{const f=await fixture({logsFail:true});await assert.rejects(f.session.candidates(f.p.contexts));assert.ok(!f.events.some(x=>/^(stop|rm):/.test(x)));assert.equal(f.session.matrix.mediator.runtime.cleanup,'UNKNOWN');assert.equal(JSON.stringify(f.session.matrix).includes('SECRET'),false);});
test('primary evidence persistence failure stops before stop/rm and other builds',async()=>{const f=await fixture({persistFail:true});await assert.rejects(f.session.candidates(f.p.contexts));assert.ok(!f.events.some(x=>/^(stop|rm):/.test(x)));assert.equal(f.states.size,1);assert.deepEqual(f.builds,['mediator']);});
test('cached-base older Node is captured numerically and rejected with cleanup before a build',async()=>{const f=await fixture({oldNode:true});const r=await f.session.container({key:'base-runtime',role:'base-runtime',image:id('b'),kind:'node',nodePath:'/nodejs/bin/node',args:['-e','probe']});assert.equal(r.primaryFailure,'A2C_NODE_MINOR_UNSUPPORTED');assert.deepEqual(r.nodeObserved,{major:24,minor:11,patch:1});assert.equal(r.cleanup,'REMOVED');assert.equal(f.builds.length,0);});
test('pre-build source check uses only the exact readonly snapshot mount and complete gate result',async()=>{const f=await fixture();const r=await f.session.container({key:'source-mediator',role:'mediator',image:id('b'),kind:'source',nodePath:'/nodejs/bin/node',mount:root,args:['scripts/step05-four-role-image-import-check.mjs','mediator'],node,files:84});assert.equal(r.status,'PASS');assert.equal(r.result.productionPackages,63);assert.equal(r.cleanup,'REMOVED');assert.equal(f.builds.length,0);});
test('writable preflight mount is rejected without starting or deleting an unverified container',async()=>{const f=await fixture({badMount:true});const r=await f.session.container({key:'source-mediator',role:'mediator',image:id('b'),kind:'source',nodePath:'/nodejs/bin/node',mount:root,args:['scripts/step05-four-role-image-import-check.mjs','mediator'],node,files:84});assert.equal(r.status,'FAILED');assert.equal(r.cleanup,'UNKNOWN');assert.ok(!f.events.some(x=>/^(start|rm):/.test(x)));});
test('a derived image cannot alias any base or historical immutable image identity',async()=>{const f=await fixture({aliasBase:true});await assert.rejects(f.session.candidates(f.p.contexts),/DERIVED_EQUALS_BASE/);assert.deepEqual(f.builds,['mediator']);assert.equal(f.states.size,0);});
test('insufficient total budget prevents a build and marker claim, rather than starting a doomed build',async()=>{const f=await fixture();f.session.budgetMs=1200000;await assert.rejects(f.session.candidates(f.p.contexts),/INSUFFICIENT_REMAINING_BUILD_BUDGET/);assert.equal(f.builds.length,0);await assert.rejects(readFile(f.directory+'/mediator-build.marker'),{code:'ENOENT'});});
test.after(async()=>{await rm(root,{recursive:true,force:true});});
