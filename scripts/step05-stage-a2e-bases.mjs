// Passive cache proof first. No command runs at import; runtime pulls are impossible here.
import {readFile,lstat} from 'node:fs/promises';
import {A2D_BASES,A2D_SCOPE,A2D_MARKER,validateApprovedPins,validateDockerPlatformAPI,verifiedImage,classifyAcquisition} from './step05-stage-a2d-bases.mjs';
import {sha,claimOnce} from './step05-stage-a2c-preflight.mjs';
import {must} from './step05-four-role-candidate-support.mjs';
import {strictJSONObject,validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
export const A2E_SCOPE='oldx.stage-a2e.builder-only.mediator-first.v1';
export const A2E_MARKER='/root/.oldx-step05-stage-a2e-once-20261130';
const DIGEST=A2D_BASES.builder.ref.split('@')[1],RUNTIME_DIGEST=A2D_BASES.runtime.ref.split('@')[1];
// distribution/reference normalize.go: docker.io default; library official prefix;
// index.docker.io legacy normalization; tagged+digested source remains digest-pinned.
export const BUILDER_REPOS=Object.freeze(['node','library/node','docker.io/library/node','index.docker.io/library/node']);
export const BUILDER_ALIASES=Object.freeze([...BUILDER_REPOS.map(repo=>repo+'@'+DIGEST),A2D_BASES.builder.source]);
export function approvedMissingBuilder(result){
 if(result?.code!==1||result.timedOut!==false||result.overflow!==false||typeof result.stdout!=='string'||typeof result.stderr!=='string'||Buffer.byteLength(result.stdout)+Buffer.byteLength(result.stderr)>1048576||!['','[]'].includes(result.stdout.trim()))return false;
 const prefixes=['Error response from daemon: No such image: ','Error: No such image: ','Error: No such object: '];
 return prefixes.some(prefix=>BUILDER_ALIASES.some(alias=>result.stderr.trim()===prefix+alias));
}
function inspectRows(result){
 validateProcessCompletion(result,{limit:1048576});let rows;try{rows=JSON.parse(result.stdout);}catch{must(false,'A2E_INSPECT_JSON_INVALID');}
 must(Array.isArray(rows)&&rows.length===1,'A2E_INSPECT_ARRAY_REQUIRED');strictJSONObject('{"rows":'+result.stdout+'}');
 must(/^sha256:[a-f0-9]{64}$/.test(rows[0]?.Id??'')&&Array.isArray(rows[0]?.RepoDigests)&&rows[0].RepoDigests.every(x=>typeof x==='string'&&/^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$/.test(x)),'A2E_LOCAL_IDENTITY_UNKNOWN');return rows;
}
export function verifyA2EImage(result,key,expectedId){
 const rows=inspectRows(result),normalized=structuredClone(rows);
 if(key==='builder')normalized[0].RepoDigests=rows[0].RepoDigests.map(x=>BUILDER_ALIASES.includes(x)?A2D_BASES.builder.ref:x);
 const proof=verifiedImage({...result,stdout:JSON.stringify(normalized)},key);if(expectedId)must(proof.id===expectedId,'A2E_LOCAL_ID_DRIFT');return proof;
}
async function privateRead(path,limit){const s=await lstat(path);must(s.isFile()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077)&&s.size<=limit,'A2E_HISTORY_PRIVATE_BOUND');const raw=await readFile(path);must(raw.length<=limit,'A2E_HISTORY_READ_BOUND');return raw;}
export async function verifyA2DHistory({marker=A2D_MARKER,root='/root'}={}){
 const markerRaw=await privateRead(marker,4096),m=strictJSONObject(markerRaw.toString());
 must(m.scope===A2D_SCOPE&&/^[a-f0-9]{24}$/.test(m.attempt??'')&&m.approvedCodeRevision==='09361e6012d8112e1aa2b34f6d31d2e3ed2a714c'&&/^[a-f0-9]{40}$/.test(m.sourceRevision??''),'A2E_CONSUMED_A2D_MARKER_UNKNOWN');
 const dir=root+'/oldx-stage-a2d-'+m.attempt,s=await lstat(dir);must(s.isDirectory()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077),'A2E_HISTORY_DIRECTORY');
 const paths=[marker,dir+'/summary.json',dir+'/base-runtime-downloaded-inspect.json',dir+'/base-builder-local-inspect.json'];
 const raw=[markerRaw,...await Promise.all(paths.slice(1).map(path=>privateRead(path,1048576)))],summary=strictJSONObject(raw[1].toString()),runtimeRecord=summary.preflight?.baseAcquisitionRecords?.runtime;
 must(summary.scope===A2D_SCOPE&&summary.approvedCodeRevision===m.approvedCodeRevision&&summary.sourceRevision===m.sourceRevision&&summary.status==='STOP_NO_RETRY'&&summary.phase==='PINNED_BASE_ACQUISITION'&&runtimeRecord?.status==='PASS'&&runtimeRecord.pull==='COMPLETE'&&runtimeRecord.repositoryDigest===A2D_BASES.runtime.ref&&['mediator','gateway','backend','reader'].every(role=>summary.roles?.[role]?.status==='NOT_ATTEMPTED'),'A2E_A2D_RECEIPT_STATE_UNKNOWN');
 const runtime=verifyA2EImage(strictJSONObject(raw[2].toString()),'runtime',runtimeRecord.id),builder=strictJSONObject(raw[3].toString());
 must(approvedMissingBuilder(builder),'A2E_HISTORICAL_MISSING_TARGET_UNRESOLVED');
 return {runtimeId:runtime.id,missingAliasVerified:true,snapshots:Object.fromEntries(paths.map((path,i)=>[path,sha(raw[i])]))};
}
export function cacheInventory(result){
 validateProcessCompletion(result,{limit:2097152});const lines=result.stdout.trim()?result.stdout.trim().split(/\r?\n/):[];must(lines.length<=4096,'A2E_CACHE_ROWS_BOUND');const seen=new Set();
 return lines.map(line=>{const v=strictJSONObject(line);must(typeof v.Repository==='string'&&v.Repository.length<=256&&(v.Repository==='<none>'||/^[a-z0-9][a-z0-9._:/-]*$/.test(v.Repository))&&typeof v.Tag==='string'&&(v.Tag==='<none>'||/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(v.Tag))&&/^(?:sha256:)?[a-f0-9]{64}$/.test(v.ID??'')&&(v.Digest==='<none>'||/^sha256:[a-f0-9]{64}$/.test(v.Digest??'')),'A2E_CACHE_ROW_INVALID');
  const id=v.ID.startsWith('sha256:')?v.ID:'sha256:'+v.ID,key=[v.Repository,v.Tag,v.Digest,id].join('|');must(!seen.has(key),'A2E_CACHE_DUPLICATE_ROW');seen.add(key);return {repo:v.Repository,digest:v.Digest,id};});
}
export async function acquireA2EBases({command,save,directory,budget,beforeDownload,historical,claim=claimOnce,onRecord=()=>{}}={}){
 validateApprovedPins();must(historical?.missingAliasVerified===true&&/^sha256:[a-f0-9]{64}$/.test(historical.runtimeId??''),'A2E_HISTORICAL_PROOF_REQUIRED');
 const call=async(args,stage,{timeout=30000,limit=1048576}={})=>{const result=await command(args,{timeout:Math.min(timeout,budget()),limit});await save('a2e-'+stage,result,true);return result;};
 const record={status:'ATTEMPTED',stage:'DOCKER_API',builderPull:'NOT_ATTEMPTED',runtimePull:'FORBIDDEN'},publish=async()=>{onRecord('builder',structuredClone(record));await save('a2e-acquisition',record);};
 try{
  validateDockerPlatformAPI(await call(['version','--format','{{json .}}'],'platform-api'));
  record.stage='RUNTIME_REUSE';const runtime=verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',A2D_BASES.runtime.ref],'runtime-reuse'),'runtime',historical.runtimeId);
  record.stage='LOCAL_CACHE_INVENTORY';const inventory=cacheInventory(await call(['image','ls','--all','--digests','--no-trunc','--format','{{json .}}'],'cache-inventory',{limit:2097152}));
  const runtimeRows=inventory.filter(x=>x.repo==='gcr.io/distroless/nodejs24-debian13'&&x.digest===RUNTIME_DIGEST),builderRows=inventory.filter(x=>BUILDER_REPOS.includes(x.repo));
  must(runtimeRows.length>0,'A2E_RUNTIME_INVENTORY_NOT_CORROBORATED');must(!inventory.some(x=>x.digest===DIGEST&&!BUILDER_REPOS.includes(x.repo)),'A2E_BUILDER_PIN_OTHER_REPOSITORY_AMBIGUOUS');
  const runtimeIds=[...new Set(runtimeRows.map(x=>x.id))],builderIds=[...new Set(builderRows.map(x=>x.id))];must(runtimeIds.length+builderIds.length<=16,'A2E_RELATED_CACHE_IDS_BOUND');
  for(const [i,localId]of runtimeIds.entries())verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',localId],'runtime-inventory-'+i),'runtime',runtime.id);
  record.stage='BUILDER_CANONICAL_INSPECT';const canonical=await call(['image','inspect','--platform','linux/amd64',A2D_BASES.builder.ref],'builder-canonical');
  const missing=approvedMissingBuilder(canonical);let builder=canonical.code===0?verifyA2EImage(canonical,'builder'):null;
  must(builder!==null||missing,'A2E_MISSING_TARGET_UNRECOGNIZED');
  record.stage='BUILDER_CACHE_IDENTITY';const cached=[];
  for(const [i,localId]of builderIds.entries()){
   const raw=await call(['image','inspect',localId],'builder-inventory-'+i),rows=inspectRows(raw),hasPin=rows[0].RepoDigests.some(x=>BUILDER_ALIASES.includes(x));
   // A listing claiming the pinned digest must be confirmed by that ID's RepoDigests.
   must(!builderRows.some(x=>x.id===localId&&x.digest===DIGEST)||hasPin,'A2E_CACHE_REPODIGEST_CONTRADICTION');
   if(hasPin)cached.push(verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',localId],'builder-platform-'+i),'builder',builder?.id));
  }
  if(cached.length){must(new Set(cached.map(x=>x.id)).size===1,'A2E_CACHED_PLATFORM_ID_AMBIGUOUS');builder??=cached[0];}
  if(builder){must(cached.length>0,'A2E_BUILDER_INVENTORY_NOT_CORROBORATED');record.builderPull='SKIPPED_VERIFIED_CACHE';}
  else{
   // Complete named cache evidence and exact finite missing-target error BOTH required.
   must(missing&&!builderRows.some(x=>x.digest===DIGEST),'A2E_BUILDER_ABSENCE_NOT_PROVEN');await beforeDownload('builder');
   await claim(directory+'/builder-download.marker',{scope:A2E_SCOPE,repositoryDigest:A2D_BASES.builder.ref});record.stage='BUILDER_PINNED_DOWNLOAD';record.builderPull='ATTEMPTED';await publish();
   const pull=await call(['pull','--platform','linux/amd64',A2D_BASES.builder.ref],'builder-pull',{timeout:600000});record.download=classifyAcquisition(pull);
   must(pull.code===0&&pull.timedOut===false&&pull.overflow===false,'A2E_'+record.download.category);validateProcessCompletion(pull,{limit:1048576});
   const digests=[...pull.stdout.matchAll(/^Digest:\s*(sha256:[a-f0-9]{64})\s*$/gm)].map(x=>x[1]);must(digests.length===1&&digests[0]===DIGEST,'A2E_BUILDER_PULL_DIGEST_UNVERIFIED');
   record.builderPull='COMPLETE';record.stage='DOWNLOADED_BUILDER_IDENTITY';builder=verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',A2D_BASES.builder.ref],'builder-downloaded'),'builder');
  }
  Object.assign(record,{status:'PASS',stage:'COMPLETE',runtimeId:runtime.id,builderId:builder.id,inventoryRows:inventory.length,relatedIds:runtimeIds.length+builderIds.length});await publish();return {runtime,builder};
 }catch(error){record.status='STOP_NO_RETRY';record.failure=/^A2[CDE]_[A-Z0-9_]{1,96}$/.test(error?.code??'')?error.code:'A2E_UNKNOWN_STOP';await publish();throw error;}
}
