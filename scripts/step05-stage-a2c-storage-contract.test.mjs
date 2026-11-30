// NEW offline cases only. No PowerShell, Docker or network process is executed.
import test from 'node:test';import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';import {mkdtemp,rm,access} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';
import {readWindowsStorage,validateWindowsStorage} from './step05-stage-a2c-windows-storage.mjs';
import {strictJSONObject,validateProcessCompletion,WINDOWS_STORAGE_SCHEMA} from './step05-stage-a2c-subprocess-contract.mjs';
import {WINDOWS_STORAGE_SCRIPT,MIN_FREE,claimOnce,requireAbsentMarker} from './step05-stage-a2c-preflight.mjs';
import {parseApproval} from './step05-stage-a2c-once.mjs';import {A2CSession} from './step05-stage-a2c-session.mjs';
const pass={schema:WINDOWS_STORAGE_SCHEMA,status:'PASS',phase:'COMPLETE',distroMatchCount:1,distro:'OLDX-Ubuntu-24.04',drive:'D',driveReady:true,freeBytes:59*1024**3,totalBytes:92*1024**3};
const ok=(v=pass,stderr='')=>({code:0,timedOut:false,overflow:false,stdout:JSON.stringify(v),stderr});
for(const stderr of ['', 'Windows interop notice\n', 'unknown private /example/token=NEVER_PRINT\n'])test('actual storage transport: validated PASS accepts stderr bytes '+stderr.length,async()=>{
 let calls=0;const result=await readWindowsStorage({env:{PATH:'/test',WSL_INTEROP:'/interop',SECRET:'not-forwarded'},transport:async(exe,args,options)=>{
  calls++;assert.equal(exe,'/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe');assert.deepEqual(args.slice(0,4),['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand']);
  assert.equal(Buffer.from(args[4],'base64').toString('utf16le'),WINDOWS_STORAGE_SCRIPT);assert.deepEqual(options,{timeout:12000,limit:8192,env:{PATH:'/test',WSL_INTEROP:'/interop',WSL_DISTRO_NAME:'OLDX-Ubuntu-24.04'}});return ok(pass,stderr);
 }});assert.equal(calls,1);assert.equal(result.freeBytes,pass.freeBytes);assert.equal(result.diagnostic.stderrPresent,!!stderr);
 assert.equal(result.diagnostic.stderrSha256,createHash('sha256').update(stderr).digest('hex'));assert.equal(result.diagnostic.stderrClass,stderr?'UNCLASSIFIED_STDERR':'NONE');
 assert.deepEqual(Object.keys(result.diagnostic).sort(),['complete','exitCode','stderrBytes','stderrClass','stderrPresent','stderrSha256'].sort());assert.ok(!JSON.stringify(result).includes('NEVER_PRINT'));
});
const failures=[
 ['exit1',{...ok(),code:1}],['spawn failure',{...ok(),code:-1}],['signal exit',{...ok(),code:null}],['string exit',{...ok(),code:'0'}],
 ['timeout',{...ok(),timedOut:true}],['overflow',{...ok(),overflow:true}],['missing timeout',{...ok(),timedOut:undefined}],['missing overflow',{...ok(),overflow:undefined}],
 ['malformed',{...ok(),stdout:'{"status":'}],['trailing',{...ok(),stdout:JSON.stringify(pass)+'x'}],['two objects',{...ok(),stdout:JSON.stringify(pass)+JSON.stringify(pass)}],
 ['null',{...ok(),stdout:'null'}],['array',{...ok(),stdout:'[]'}],['scalar',{...ok(),stdout:'"PASS"'}],['missing stderr',{...ok(),stderr:undefined}],['nonstring stdout',{...ok(),stdout:pass}],
 ['duplicate',{...ok(),stdout:JSON.stringify(pass).replace('"drive":"D"','"drive":"D","drive":"D"')}],
 ['escaped duplicate',{...ok(),stdout:JSON.stringify(pass).replace('"drive":"D"','"drive":"D","\\u0064rive":"D"')}],
 ['explicit STOP',ok({schema:WINDOWS_STORAGE_SCHEMA,status:'STOP',phase:'STOP',code:'WINDOWS_STORAGE_PROBE_FAILED'})],
 ['fatal stderr',ok(pass,'At line:1 char:2\n')],['fatal category',ok(pass,'CategoryInfo : failure\n')],['fatal exception',ok(pass,'RuntimeException: failure\n')],
 ['contradictory stderr',ok(pass,JSON.stringify({schema:WINDOWS_STORAGE_SCHEMA,status:'STOP'}))],
 ['output overflow bytes',ok(pass,'é'.repeat(4096))],['stdout overflow bytes',{...ok(),stdout:' '.repeat(8192)+JSON.stringify(pass)}],
];
for(const [key,value]of Object.entries({schema:'unknown',status:'STOP',phase:'INCOMPLETE',distroMatchCount:2,distro:'Ubuntu',drive:'C',driveReady:false,freeBytes:MIN_FREE-1,totalBytes:0}))failures.push(['invalid '+key,ok({...pass,[key]:value})]);
for(const [key,value]of [['freeBytes',-1],['freeBytes',1.5],['freeBytes','63350767616'],['freeBytes',null],['freeBytes',Number.MAX_SAFE_INTEGER+1],['totalBytes',-1],['totalBytes',1.5],['totalBytes','98784247808'],['totalBytes',Number.MAX_SAFE_INTEGER+1],['distroMatchCount','1'],['distroMatchCount',0],['driveReady','true'],['freeBytes',pass.totalBytes+1]])failures.push(['invalid type/range '+key+' '+String(value),ok({...pass,[key]:value})]);
for(const key of Object.keys(pass)){const v={...pass};delete v[key];failures.push(['missing key '+key,ok(v)]);}
failures.push(['extra key',ok({...pass,error:'failure'})]);
for(const [name,result]of failures)test('storage fail closed: '+name,async()=>{
 let calls=0;await assert.rejects(readWindowsStorage({transport:async()=>{calls++;return result;}}));assert.equal(calls,1);
});
test('threshold is exact bytes; JSON whitespace allowed',()=>{assert.equal(validateWindowsStorage({...ok({...pass,freeBytes:MIN_FREE,totalBytes:MIN_FREE}),stdout:' \n'+JSON.stringify({...pass,freeBytes:MIN_FREE,totalBytes:MIN_FREE})+'\n'}).freeBytes,MIN_FREE);});
test('nested escaped duplicates and excessive depth fail; punctuation inside strings remains valid',()=>{
 assert.throws(()=>strictJSONObject('{"outer":{"a":1,"\\u0061":2}}'));assert.throws(()=>strictJSONObject('{"x":'+ '['.repeat(33)+'0'+']'.repeat(33)+'}'));
 assert.deepEqual(strictJSONObject('{"text":"{ \\\"x\\\": [ ] }","nested":[{"x":1},{"x":2}]}').nested,[{x:1},{x:2}]);
});
test('failed actual storage path cannot reach a following marker claim; existing marker preserved',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'a2c-storage-marker-')),marker=join(dir,'marker');try{
  await assert.rejects((async()=>{await readWindowsStorage({transport:async()=>ok({...pass,drive:'C'})});await claimOnce(marker,{test:true});})());await assert.rejects(access(marker));
  await claimOnce(marker,{test:true});await assert.rejects(requireAbsentMarker(marker));await assert.rejects(claimOnce(marker,{test:false}));
 }finally{await rm(dir,{recursive:true});}
});
test('default OFF still requires exact new approval shape',()=>{assert.throws(()=>parseApproval([]));assert.throws(()=>parseApproval(['--execute-a2c-once']));});
// Short-process session fixtures: real container/cleanup state machine, synthetic transport only.
async function shortSession(kind,stderr,{badNode=false,badGate=false,badExit=false}={}){
 const dir=await mkdtemp(join(tmpdir(),'a2c-stderr-short-')),attempt='1'.repeat(24),revision='a'.repeat(40),id='b'.repeat(64),image='sha256:'+'c'.repeat(64),node={major:24,minor:22,patch:3};let state,removed=false;const saved=[];
 const command=async args=>{
  if(args[0]==='create'){const labels={};for(let i=0;i<args.length;i++)if(args[i]==='--label'){const [k,v]=args[i+1].split('=');labels[k]=v;}
   state={Id:id,Name:'/'+args[args.indexOf('--name')+1],Image:image,Config:{Labels:labels,User:'65532:65532',Env:['OLDX_H2AH_ENABLED=false'],Entrypoint:['/nodejs/bin/node'],Cmd:['test']},HostConfig:{NetworkMode:'none',ReadonlyRootfs:true,PortBindings:null,Binds:null,PidsLimit:128,Memory:805306368,MemorySwap:805306368,NanoCpus:1000000000,CapDrop:['ALL'],SecurityOpt:['no-new-privileges:true'],RestartPolicy:{Name:'no'},LogConfig:{Type:'local',Config:{'max-size':'1m','max-file':'1',compress:'false'}}},Mounts:[],State:{Status:'exited',Running:false,Paused:false,Restarting:false,Dead:false,ExitCode:badExit?1:0,OOMKilled:false}};return {...ok(),stdout:id};}
  if(args[0]==='inspect')return {...ok(),stdout:JSON.stringify([state])};
  if(args[0]==='start')return {...ok(),stdout:id};if(args[0]==='wait')return {...ok(),stdout:badExit?'1':'0'};
  if(args[0]==='logs')return ok(kind==='node'?{schema:'oldx.a2c.node.v1',node:badNode?'24.11.1':'24.22.3',uid:65532,gid:65532}:{schema:'oldx.image-import-gate.v2',role:'gateway',stage:'COMPLETE',node,code:'PASS',passed:!badGate,sourceImports:84,packageImports:0,productionPackages:0,failures:[],dependencyFailures:[]},stderr);
  if(args[0]==='rm'){assert.equal(args[1],id);removed=true;return {...ok(),stdout:id};}throw Error('UNAPPROVED_TEST_TRANSPORT');
 };
 try{const s=new A2CSession({directory:dir,attempt,revision,command,save:async(name,value)=>saved.push(structuredClone(value))});const result=await s.container({key:'new-'+kind,image,role:'gateway',nodePath:'/nodejs/bin/node',args:['test'],kind,node,files:84});assert.equal(removed,true);assert.equal(result.cleanup,'REMOVED');assert.ok(saved.length>=2);return result;}finally{await rm(dir,{recursive:true});}
}
for(const kind of ['node','source'])test('related '+kind+' session accepts incidental stderr with actual strict report and cleanup',async()=>{const r=await shortSession(kind,'interop notice\n');assert.equal(r.status,'PASS');assert.equal(r.subprocessDiagnostic.stderrPresent,true);});
for(const [name,kind,stderr,opts]of [['old Node','node','notice',{badNode:true}],['bad source gate','source','notice',{badGate:true}],['actual nonzero exit','node','notice',{badExit:true}],['fatal source stderr','source','Error: fatal',{}],['structured failed gate','source',JSON.stringify({schema:'oldx.image-import-gate.v2',passed:false}),{}]])test('related session retains rejection and cleanup: '+name,async()=>{assert.equal((await shortSession(kind,stderr,opts)).status,'FAILED');});
test('fatal screening is anchored; ordinary text containing error is not blindly rejected',()=>{assert.equal(validateProcessCompletion(ok(pass,'warning: zero error count\n')).stderrPresent,true);});
