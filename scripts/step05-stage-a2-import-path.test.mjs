import test from 'node:test';import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir,mkdtemp,cp,chmod,rm} from 'node:fs/promises';import {tmpdir} from 'node:os';
import {resolve,dirname} from 'node:path';import {fileURLToPath} from 'node:url';import {execFile} from 'node:child_process';import {promisify} from 'node:util';
import {createHash} from 'node:crypto';import {ROLES,BUILD_CHECKS,entrypoint} from './step05-four-role-package-policy.mjs';
import {prepareCandidateContext,materializeApp} from './step05-four-role-packaging.mjs';import {nodePolicy} from './step05-four-role-image-import-check.mjs';
const run=promisify(execFile),root=resolve(dirname(fileURLToPath(import.meta.url)),'..'),hash=b=>createHash('sha256').update(b).digest('hex');
const temp=await mkdtemp(resolve(tmpdir(),'oldx-a2-import-'));await chmod(temp,0o755);
const drop=resolve(temp,'nonroot.mjs');await writeFile(drop,"process.setgid(65532);process.setuid(65532);\n",{mode:0o644});
async function check(app,role='reader',env={}){
 let result;try{result=await run(process.execPath,['--import',drop,resolve(app,'scripts/step05-four-role-image-import-check.mjs'),role],{cwd:app,timeout:20000,maxBuffer:131072,env:{PATH:process.env.PATH,NODE_ENV:'production',OLDX_H2AH_ENABLED:'false',...env}});result.code=0;}
 catch(e){result={stdout:e.stdout,stderr:e.stderr,code:e.code};}
 assert.equal(result.stderr,'');assert.equal(typeof result.code,'number');return {...result,report:JSON.parse(result.stdout)};
}
async function synthetic(sources,mutate=async()=>{},role='reader'){
 const app=await mkdtemp(resolve(temp,'app-'));await chmod(app,0o755);
 const files={...sources,[entrypoint(role)]:sources[entrypoint(role)]??'export const ok=true;'};
 for(const file of BUILD_CHECKS){const out=resolve(app,file);await mkdir(dirname(out),{recursive:true});await writeFile(out,await readFile(resolve(root,file)),{mode:0o444});}
 for(const [file,text]of Object.entries(files)){const out=resolve(app,file);await mkdir(dirname(out),{recursive:true});await writeFile(out,text,{mode:0o444});}
 const base=resolve(app,'deployment/four-role/'+role);await mkdir(base,{recursive:true});
 await writeFile(resolve(base,'copy-closure.json'),JSON.stringify({role,entrypoint:entrypoint(role),files:Object.keys(files)}));
 const pkg=JSON.stringify({type:'module',dependencies:{}}),lock=JSON.stringify({lockfileVersion:3,packages:{'':{dependencies:{}}}});
 await writeFile(resolve(app,'package.json'),pkg,{mode:0o444});await writeFile(resolve(app,'package-lock.json'),lock,{mode:0o444});
 const provenance={role,sourceRevision:'a'.repeat(40),files:Object.fromEntries([...Object.entries(files).map(([p,s])=>[p,hash(s)]),['package.json',hash(pkg)],['package-lock.json',hash(lock)]])};
 await writeFile(resolve(app,'deployment/four-role/source-provenance.json'),JSON.stringify(provenance));await mutate(app);return app;
}
test('Node minimum unchanged; exact policy categories distinguish major/minor/unknown',()=>{
 assert.equal(nodePolicy('24.11.9').code,'NODE_MINOR_UNSUPPORTED');assert.equal(nodePolicy('26.13.0').code,'NODE_MAJOR_UNSUPPORTED');assert.equal(nodePolicy('v24.12.0').code,'NODE_VERSION_UNKNOWN');assert.equal(nodePolicy('24.12.0').code,null);
});
test('actual CLI rejects wrong OFF environment with structured stage and no private exception',async()=>{const app=await synthetic({});const {code,report}=await check(app,'reader',{OLDX_H2AH_ENABLED:'true'});assert.equal(code,1);assert.equal(report.code,'DEFAULT_OFF_REQUIRED');assert.equal(report.stage,'ROOT');});
test('actual CLI aggregates missing modules and missing named exports in one report',async()=>{
 const app=await synthetic({[entrypoint('reader')]:"import './absent-a.mjs';",'scripts/another.mjs':"import './absent-b.mjs';",'scripts/exports.mjs':"import {missing} from './valid.mjs';",'scripts/valid.mjs':'export const ok=true;'});
 const {report,code}=await check(app);assert.equal(code,1);assert.equal(report.failures.filter(x=>x.category==='ERR_MODULE_NOT_FOUND').length,2);assert.ok(report.failures.some(x=>x.category==='IMPORT_OR_EXPORT_FAILED'));
});
for(const [name,source]of [['network',"await fetch('https://private.invalid/token');"],['listener',"import net from 'node:net';net.createServer().listen(0);"],['credential',"import fs from 'node:fs';fs.readFileSync('/run/oldx/config/runtime.json');"],['early-exit','process.exit(0);'],['timer','setInterval(()=>{},1000);'],['private-log',"console.log('SECRET_TEST_VALUE_DO_NOT_EMIT');"]]){
 test('actual CLI fails closed on '+name+' import side effect',async()=>{const app=await synthetic({[entrypoint('reader')]:source});const {report,code,stdout}=await check(app);assert.equal(code,1);assert.ok(report.failures.some(x=>x.category==='IMPORT_SIDE_EFFECT_DENIED'));assert.equal(stdout.includes('SECRET_TEST_VALUE_DO_NOT_EMIT'),false);});
}
test('actual CLI verifies all copied source and lock hashes before acceptance',async()=>{
 const app=await synthetic({},async app=>{await chmod(resolve(app,'package-lock.json'),0o644);await writeFile(resolve(app,'package-lock.json'),JSON.stringify({packages:{}}));});
 const {report,code}=await check(app);assert.equal(code,1);assert.ok(report.failures.some(x=>x.category==='SOURCE_HASH_OR_TYPE_MISMATCH'));
});
test('actual Mediator CLI rejects every missing SDK import without ambient dependency fallback',async()=>{
 const app=await synthetic({},async app=>{
  const pkg=JSON.stringify({type:'module',dependencies:{'firebase-admin':'14.5.1'}}),lock=JSON.stringify({lockfileVersion:3,packages:{'':{dependencies:{'firebase-admin':'14.5.1'}},'node_modules/firebase-admin':{version:'14.5.1'}}});
  for(const [name,text]of [['package.json',pkg],['package-lock.json',lock]]){await chmod(resolve(app,name),0o644);await writeFile(resolve(app,name),text);}
  const file=resolve(app,'deployment/four-role/source-provenance.json'),p=JSON.parse(await readFile(file,'utf8'));p.files['package.json']=hash(pkg);p.files['package-lock.json']=hash(lock);await writeFile(file,JSON.stringify(p));
 },'mediator');
 const {report,code}=await check(app,'mediator');assert.equal(code,1);assert.equal(report.failures.filter(x=>x.kind==='package'&&x.category==='ERR_MODULE_NOT_FOUND').length,2);assert.ok(report.dependencyFailures.some(x=>x.code==='PRODUCTION_PACKAGE_MISSING'));
});
const matrix=[];
for(const role of ROLES)test(role+': actual Docker RUN CLI path with complete COPY tree as UID65532',async()=>{
 const context=resolve(temp,role+'-context'),app=resolve(temp,role+'-app');
 await prepareCandidateContext({root,role,target:context,sourceRevision:'5d3f037a6ce68bed2fb0954103f63abed3d885f5'});await materializeApp({context,role,target:app});
 if(['mediator','backend'].includes(role)){assert.ok(process.env.OLDX_OFFLINE_DEPENDENCY_ROOT);await cp(resolve(process.env.OLDX_OFFLINE_DEPENDENCY_ROOT,role,'node_modules'),resolve(app,'node_modules'),{recursive:true});}
 const {report,code}=await check(app,role);assert.equal(code,0,JSON.stringify(report));assert.equal(report.passed,true);assert.equal(report.sourceImports,84);assert.equal(report.node.major,24);
 const docker=(await readFile(resolve(root,'deployment/four-role/Dockerfile.'+role),'utf8')).replaceAll('\r\n','\n');assert.ok(docker.includes('USER 65532:65532\nRUN --network=none ["/nodejs/bin/node", "scripts/step05-four-role-image-import-check.mjs", "'+role+'"]'));
 matrix.push({role,uid:65532,sourceImports:report.sourceImports,packageImports:report.packageImports,packages:report.productionPackages,node:report.node,code:report.code});
});
test.after(async()=>{console.log('A2_NONROOT_CLI_MATRIX='+JSON.stringify(matrix));await rm(temp,{recursive:true,force:true});});
