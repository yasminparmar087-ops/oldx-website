// NEW A2D cases only; command transport is synthetic. Never executes Docker/network.
import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,readFile,writeFile,chmod,rm,access} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,resolve} from 'node:path';import {spawnSync} from 'node:child_process';
import {A2D_BASES,A2D_MARKER,A2D_SCOPE,acquirePinnedBases,validateApprovedPins,validateDockerPlatformAPI,verifyConsumedA2C,classifyAcquisition} from './step05-stage-a2d-bases.mjs';
import {parseA2DApproval} from './step05-stage-a2d-once.mjs';import {A2CSession,privateStore} from './step05-stage-a2c-session.mjs';
import {MARKER,SCOPE,BASES,claimOnce} from './step05-stage-a2c-preflight.mjs';
const ok=stdout=>({code:0,timedOut:false,overflow:false,stdout,stderr:''}),json=v=>ok(JSON.stringify(v));
const api=json({Client:{ApiVersion:'1.54'},Server:{ApiVersion:'1.54'}}),id='sha256:'+'b'.repeat(64),revision='a'.repeat(40),attempt='c'.repeat(24);
const image=key=>({Id:id,Os:'linux',Architecture:'amd64',RepoDigests:[A2D_BASES[key].ref],Config:{},Descriptor:{digest:'sha256:'+'d'.repeat(64),mediaType:'application/vnd.oci.image.manifest.v1+json',size:123}});
async function acquisition(options={}){
 const dir=await mkdtemp(join(tmpdir(),'a2d-acquisition-')),commands=[],records=[],cache=new Set(options.present??[]),downloads=[],published={};let checks=0;
 await writeFile(dir+'/historic.marker','consumed');const save=await privateStore(dir+'/evidence');
 try{
  const result=await acquirePinnedBases({directory:dir,onRecord:(key,v)=>{published[key]=v;},save:async(n,v,x)=>{records.push([n,structuredClone(v)]);return save(n,v,x);},budget:()=>6000000,beforeDownload:async()=>{checks++;if(options.diskFail)throw Object.assign(Error(),{code:'A2D_STORAGE_STOP'});},command:async(args,opts)=>{
   commands.push(args);assert.ok(opts.limit===1048576&&opts.timeout>0&&opts.timeout<=600000);if(args[0]==='version'){assert.deepEqual(args,['version','--format','{{json .}}']);return options.api??api;}
   const key=Object.keys(A2D_BASES).find(k=>A2D_BASES[k].ref===args.at(-1));assert.ok(key,'only exact two approved immutable refs');
   assert.deepEqual(args.slice(1,-1),args[0]==='pull'?['--platform','linux/amd64']:['inspect','--platform','linux/amd64']);
   if(args[0]==='image'){
    if(options.inspectError)return options.inspectError;
    if(!cache.has(key))return {code:1,timedOut:false,overflow:false,stdout:'[]\n',stderr:'Error response from daemon: No such image: '+A2D_BASES[key].ref};
    return options.inspectOutput??json([{...image(key),...(options.override??{})}]);
   }
   assert.equal(args[0],'pull');downloads.push(key);await access(dir+'/base-'+key+'-download.marker');cache.add(key);
   return options.pullResult??ok('Digest: '+A2D_BASES[key].ref.split('@')[1]+'\nStatus: Downloaded\n');
  }});return {result,commands,downloads,checks,records,published};
 }catch(error){return {error,commands,downloads,checks,records,published};}
 finally{assert.equal(await readFile(dir+'/historic.marker','utf8'),'consumed');await rm(dir,{recursive:true});}
}
for(const [name,present,expected]of [['both missing',[],['runtime','builder']],['one present',['runtime'],['builder']],['both present',['runtime','builder'],[]]])test('A2D acquisition '+name+' uses exact conditional pulls',async()=>{
 const r=await acquisition({present});assert.ifError(r.error);assert.deepEqual(r.downloads,expected);assert.equal(r.checks,expected.length);assert.deepEqual(Object.keys(r.result),['runtime','builder']);
 for(const k of Object.keys(r.result)){assert.equal(r.result[k].id,id);assert.notEqual(r.result[k].descriptor.digest,r.result[k].repositoryDigest.split('@')[1]);assert.match(r.result[k].identityMeaning,/NOT_RAW_CHILD_PROOF/);}
});
test('no flags and old A2C flags remain hard-OFF before IO',()=>{
 for(const args of [[],['--execute-a2c-once'],['--execute-a2d-once']])assert.throws(()=>parseA2DApproval(args));
 const r=spawnSync(process.execPath,['--experimental-vm-modules',resolve('scripts/step05-stage-a2d-once.mjs')],{encoding:'utf8',timeout:10000});assert.equal(r.status,1);assert.equal(JSON.parse(r.stdout).code,'A2D_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');assert.equal(r.stderr,'');
 assert.notEqual(A2D_MARKER,MARKER);assert.notEqual(A2D_SCOPE,SCOPE);
});
test('approved flags exact; mutable/alternate/missing source pins fail',()=>{
 const args=['--execute-a2d-once','--approve-at-most-two-exact-public-base-pulls','--approve-two-base-probes-and-four-source-checks','--approve-anonymous-locked-npm-and-mediator-first-builds','--approved-source-sha',revision];assert.equal(parseA2DApproval(args),revision);assert.throws(()=>parseA2DApproval([...args,'--retry']));
 for(const ref of ['node:latest',BASES.builder.ref.replace('dc26','aaaa')])assert.throws(()=>validateApprovedPins({...BASES,builder:{ref}}));assert.throws(()=>validateApprovedPins({runtime:BASES.runtime}));
});
for(const [name,response,category]of [
 ['timeout',{...ok(''),timedOut:true,code:null},'DOWNLOAD_TIMEOUT'],['overflow',{...ok(''),overflow:true,code:1},'DOWNLOAD_OUTPUT_OVERFLOW'],
 ['not found',{...ok(''),code:1,stderr:'manifest unknown'},'DIGEST_UNAVAILABLE'],['rate limit',{...ok(''),code:1,stderr:'toomanyrequests'},'REGISTRY_RATE_LIMIT'],
 ['auth',{...ok(''),code:1,stderr:'unauthorized'},'REGISTRY_AUTH_DENIED'],['network',{...ok(''),code:1,stderr:'no such host'},'NETWORK_OR_TLS_FAILURE'],
 ['TLS',{...ok(''),code:1,stderr:'certificate validation failed'},'NETWORK_OR_TLS_FAILURE'],['digest',{...ok(''),code:1,stderr:'unexpected digest'},'DIGEST_VERIFICATION_FAILURE'],
 ['unknown',{...ok(''),code:1,stderr:'secret host /private/token'},'DOWNLOAD_FAILURE_UNCLASSIFIED']
])test('failed '+name+' download stops once before second base: safe '+category,async()=>{
 const r=await acquisition({pullResult:response});assert.ok(r.error);assert.deepEqual(r.downloads,['runtime']);assert.equal(r.checks,1);assert.equal(classifyAcquisition(response).category,category);assert.ok(!JSON.stringify(classifyAcquisition(response)).includes('secret'));assert.equal(r.published.runtime.stage,'PINNED_DOWNLOAD');assert.equal(r.published.runtime.status,'STOP_NO_RETRY');
});
for(const [name,override]of [['wrong digest',{RepoDigests:['node@sha256:'+'f'.repeat(64)]}],['wrong arch',{Architecture:'arm64'}],['wrong OS',{Os:'windows'}],['bad identity',{Id:'latest'}],['unexpected volumes',{Config:{Volumes:{'/data':{}}}}],['unexpected healthcheck',{Config:{Healthcheck:{Test:['CMD','x']}}}],['bad descriptor',{Descriptor:{digest:'bad'}}]])test('cached '+name+' stops without any pull',async()=>{const r=await acquisition({present:['runtime','builder'],override});assert.ok(r.error);assert.equal(r.downloads.length,0);});
for(const response of [{...ok('[]'),code:1,stderr:'permission denied'},{...ok('[]'),code:1,stderr:'Cannot connect to daemon'},{...ok('[]'),code:1,timedOut:true,stderr:'unknown'},{...ok('[]'),code:1,overflow:true,stderr:'unknown'}])test('ambiguous inspect failure cannot authorize download '+response.stderr+' '+response.timedOut+' '+response.overflow,async()=>{const r=await acquisition({inspectError:response});assert.ok(r.error);assert.equal(r.downloads.length,0);});
for(const out of ['','Digest: sha256:'+'f'.repeat(64)+'\n','Digest: sha256:'+'f'.repeat(64)+'\nDigest: sha256:'+'f'.repeat(64)+'\n'])test('successful pull without unique exact approved digest stops: '+out.length,async()=>{const r=await acquisition({pullResult:ok(out)});assert.ok(r.error);assert.deepEqual(r.downloads,['runtime']);});
test('storage fail before download claims no download and stops',async()=>{const r=await acquisition({diskFail:true});assert.equal(r.error.code,'A2D_STORAGE_STOP');assert.equal(r.downloads.length,0);});
test('complete JSON required: trailing members and duplicate fields cannot pass inspect',async()=>{
 const raw=JSON.stringify([image('runtime')]);for(const stdout of [raw+',"extra":1',raw.replace('"Architecture":"amd64"','"Architecture":"amd64","Architecture":"amd64"')]){const r=await acquisition({present:['runtime','builder'],inspectOutput:ok(stdout)});assert.ok(r.error);assert.equal(r.downloads.length,0);}
});
test('downloaded identity mismatch stops before second download and records exact stage',async()=>{const r=await acquisition({override:{Architecture:'arm64'}});assert.ok(r.error);assert.deepEqual(r.downloads,['runtime']);assert.equal(r.published.runtime.stage,'DOWNLOADED_INSPECT');assert.equal(r.published.runtime.status,'STOP_NO_RETRY');});
test('platform API unknown/old or incomplete fails before downloads',async()=>{
 for(const response of [json({Client:{ApiVersion:'1.48'},Server:{ApiVersion:'1.54'}}),json({Client:{ApiVersion:'1.54'},Server:{ApiVersion:'1.48'}}),json({}),{...api,timedOut:true}]){assert.throws(()=>validateDockerPlatformAPI(response));const r=await acquisition({api:response});assert.ok(r.error);assert.equal(r.commands.length,1);}
});
test('consumed A2C marker verified and never overwritten, replay-exclusive A2D marker',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'a2d-history-')),path=dir+'/old',next=dir+'/new';try{const marker={scope:SCOPE,attempt,sourceRevision:revision,approvedCodeRevision:revision};await writeFile(path,JSON.stringify(marker),{mode:0o600});await chmod(path,0o600);const proof=await verifyConsumedA2C(path);assert.match(proof[path],/^[a-f0-9]{64}$/);assert.equal(await readFile(path,'utf8'),JSON.stringify(marker));await claimOnce(next,{scope:A2D_SCOPE});await assert.rejects(claimOnce(next,{scope:A2D_SCOPE}));await writeFile(path,'{}');await assert.rejects(verifyConsumedA2C(path));}finally{await rm(dir,{recursive:true});}
});
// Actual reused container state machine with NEW A2D names/scopes and synthetic Docker.
async function a2dRuntime({oldNode=false,removeFail=false,scopeDrift=false}={}){
 const dir=await mkdtemp(join(tmpdir(),'a2d-runtime-')),commands=[],records=[];let state;
 const session=new A2CSession({profile:'A2D',directory:dir,attempt,revision,save:async(n,v)=>records.push(structuredClone(v)),command:async args=>{
  commands.push(args);if(args[0]==='create'){
   const labels={};for(let i=0;i<args.length;i++)if(args[i]==='--label'){const [k,v]=args[i+1].split('=');labels[k]=v;}
   assert.equal(labels['oldx.a2c.scope'],A2D_SCOPE);assert.ok(args[args.indexOf('--name')+1].startsWith('oldx-a2d-'));if(scopeDrift)labels['oldx.a2c.scope']=SCOPE;
   state={Id:'b'.repeat(64),Name:'/'+args[args.indexOf('--name')+1],Image:id,Config:{Labels:labels,User:'65532:65532',Env:['OLDX_H2AH_ENABLED=false'],Entrypoint:['/nodejs/bin/node'],Cmd:['probe']},HostConfig:{NetworkMode:'none',ReadonlyRootfs:true,PortBindings:null,Binds:null,PidsLimit:128,Memory:805306368,MemorySwap:805306368,NanoCpus:1000000000,CapDrop:['ALL'],SecurityOpt:['no-new-privileges:true'],RestartPolicy:{Name:'no'},LogConfig:{Type:'local',Config:{'max-size':'1m','max-file':'1',compress:'false'}}},Mounts:[],State:{Status:'exited',Running:false,Paused:false,Restarting:false,Dead:false,ExitCode:0,OOMKilled:false}};return ok(state.Id);
  }
  if(args[0]==='inspect')return json([state]);if(args[0]==='start')return ok(state.Id);if(args[0]==='wait')return ok('0');
  if(args[0]==='logs')return json({schema:'oldx.a2c.node.v1',node:oldNode?'24.11.1':'24.22.3',uid:65532,gid:65532});
  if(args[0]==='rm')return removeFail?{...ok(''),code:1}:ok(state.Id);throw Error('UNEXPECTED_OFFLINE_COMMAND');
 }});
 try{const result=await session.container({key:'new-base-runtime',image:id,role:'base-runtime',kind:'node',nodePath:'/nodejs/bin/node',args:['probe']});const m=JSON.parse(await readFile(dir+'/new-base-runtime-runtime.marker'));assert.equal(m.scope,A2D_SCOPE);return {result,commands,records};}finally{await rm(dir,{recursive:true});}
}
test('A2D actual namespace/nonroot isolated Node probe and owned cleanup pass',async()=>{const r=await a2dRuntime();assert.equal(r.result.status,'PASS');assert.equal(r.result.cleanup,'REMOVED');});
test('unsupported actual Node probe stops with owned cleanup',async()=>{const r=await a2dRuntime({oldNode:true});assert.equal(r.result.status,'FAILED');assert.equal(r.result.cleanup,'REMOVED');});
test('A2D cleanup unknown cannot be PASS',async()=>{const r=await a2dRuntime({removeFail:true});assert.equal(r.result.status,'FAILED');assert.equal(r.result.cleanup,'UNKNOWN');});
test('old A2C scope cannot authorize A2D removal',async()=>{const r=await a2dRuntime({scopeDrift:true});assert.equal(r.result.status,'FAILED');assert.ok(!r.commands.some(x=>x[0]==='rm'));});
test('A2D candidates retain real Mediator-first gate and STOP on any failed runtime/cleanup',async()=>{
 for(const fault of ['status','cleanup','probe','shutdown']){
  const seen=[],contexts={mediator:{},gateway:{},backend:{},reader:{}},s=new A2CSession({profile:'A2D'});s.preflightAuthorized=true;s.permitContexts=contexts;s.beforeBuild=async()=>{};
  s.buildAndRuntime=async role=>{seen.push(role);const runtime={kind:'runtime',status:'PASS',primaryFailure:null,cleanup:'REMOVED',shutdown:{exit:0,oom:false},main:{oom:false},probe:{role,health:200,product:503,state:'OFF',uid:65532,node:24}};
   if(fault==='status')runtime.status='FAILED';if(fault==='cleanup')runtime.cleanup='UNKNOWN';if(fault==='probe')runtime.probe.product=200;if(fault==='shutdown')runtime.shutdown.exit=1;
   return {status:'PASS',buildExit:0,configVerified:true,imageId:id,runtime};};await assert.rejects(s.candidates(contexts));assert.deepEqual(seen,['mediator']);
 }
});
test('A2D complete real predecessor gate releases only Gateway Backend Reader in order',async()=>{
 const seen=[],contexts={mediator:{},gateway:{},backend:{},reader:{}},s=new A2CSession({profile:'A2D'});s.preflightAuthorized=true;s.permitContexts=contexts;s.beforeBuild=async()=>{};
 s.buildAndRuntime=async role=>{seen.push(role);return {status:'PASS',buildExit:0,configVerified:true,imageId:id,runtime:{kind:'runtime',status:'PASS',primaryFailure:null,cleanup:'REMOVED',shutdown:{exit:0,oom:false},main:{oom:false},probe:{role,health:200,product:503,state:'OFF',uid:65532,node:24}}};};await s.candidates(contexts);assert.deepEqual(seen,Object.keys(contexts));await assert.rejects(s.candidates(contexts));
});
test('shared Docker dispatcher still denies arbitrary pull/push/prune even in A2D',async()=>{const s=new A2CSession({profile:'A2D',command:()=>{throw Error('must not dispatch');}});for(const verb of ['pull','push','prune','login'])await assert.rejects(s.call([verb,'node:latest'],'forbidden'));});
