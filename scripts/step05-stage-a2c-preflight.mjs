import {readFile,readdir,lstat,realpath,open} from 'node:fs/promises';import {createReadStream} from 'node:fs';
import {createHash} from 'node:crypto';import {resolve,relative,dirname} from 'node:path';
import {ROLES,RUNTIME_BASE,BUILDER_BASE} from './step05-four-role-package-policy.mjs';
import {nodePolicy} from './step05-four-role-image-import-check.mjs';
import {must} from './step05-four-role-candidate-support.mjs';
export const SCOPE='oldx.stage-a2c.mediator-first.v1';
export const MARKER='/root/.oldx-step05-stage-a2c-once-20261129';
export const MIN_FREE=24*1024**3;
// Local byte identity of the already approved installation, not a vendor attestation.
export const TOOL_PINS=Object.freeze({nodeSha256:'a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01',npmTreeSha256:'c2b21430427c3ef412a932955f75cbfb50ce7541eb3a7641ef349ef8a6b68c66',npmFiles:1926});
export const BASES=Object.freeze({runtime:{ref:RUNTIME_BASE,node:'/nodejs/bin/node'},builder:{ref:BUILDER_BASE,node:'/usr/local/bin/node'}});
export const OLD_PINS=Object.freeze({mediator:'01b5d063a7836e736dda0d0f7fc32a2a78ee39bcee64d3ef3ccc22de10e6cfbe',gateway:'921fbf4ff71b918c479e4a786868368640a494c16da08e54192f25e14dc1ec4d',backend:'01ae540aa88ad0e3a6888994dd41b6b02b9d934a7a1d2e455f44b194f033b941',reader:'822e2592b1010bfa94a1fe5bc75003712485abae0369f5252ece3863723eb077'});
export const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export const hashFile=async file=>{const digest=createHash('sha256');for await(const chunk of createReadStream(file))digest.update(chunk);return digest.digest('hex');};
export async function resolveLocalDocker(candidates=['/usr/bin/docker','/usr/local/bin/docker']){
 for(const candidate of candidates)try{const path=await realpath(candidate),s=await lstat(path);if(!s.isFile()||s.uid!==0||s.mode&0o022||!(s.mode&0o111))continue;
  const file=await open(path,'r'),header=Buffer.alloc(4);try{await file.read(header,0,4,0);}finally{await file.close();}
  if(header.equals(Buffer.from([0x7f,0x45,0x4c,0x46])))return {path,sha256:await hashFile(path)};
 }catch(error){if(error.code!=='ENOENT')throw error;}
 must(false,'A2C_NATIVE_DOCKER_BINARY_UNVERIFIED');
}
export async function requireAbsentMarker(path){let exists=false;try{await lstat(path);exists=true;}catch(error){must(error.code==='ENOENT','A2C_MARKER_STATUS_UNKNOWN');}must(!exists,'A2C_ALREADY_CONSUMED');}
export async function hashToolTree(root){
 root=await realpath(root);const files=[];
 const walk=async dir=>{for(const name of (await readdir(dir)).sort()){
  const file=resolve(dir,name),s=await lstat(file);must(!s.isSymbolicLink(),'A2C_TOOL_SYMLINK');
  if(s.isDirectory())await walk(file);else {must(s.isFile()&&s.size<=16*1024*1024,'A2C_TOOL_FILE_TYPE');files.push([relative(root,file).replaceAll('\\','/'),await hashFile(file)]);}
 }};await walk(root);must(files.length>0&&files.length<20000,'A2C_TOOL_TREE_BOUND');return {files:files.length,sha256:sha(JSON.stringify(files))};
}
export function validateStorage(value,linuxBytes,dockerBytes,sameDevice=true){
 must(value?.distro==='OLDX-Ubuntu-24.04'&&value.drive==='D','A2C_D_BACKING_NOT_PROVEN');
 must([value.freeBytes,value.totalBytes,linuxBytes,dockerBytes].every(x=>Number.isSafeInteger(x)&&x>=0)&&value.freeBytes<=value.totalBytes,'A2C_STORAGE_UNKNOWN');
 must(value.freeBytes>=MIN_FREE&&linuxBytes>=MIN_FREE&&dockerBytes>=MIN_FREE,'A2C_PHYSICAL_OR_LINUX_DISK_BELOW_24_GIB');
 must(sameDevice,'A2C_DOCKER_NOT_ON_VERIFIED_D_VHD');return {backingDrive:'D',physicalFreeBytes:value.freeBytes,linuxFreeBytes:linuxBytes,dockerFreeBytes:dockerBytes,minimumBytes:MIN_FREE};
}
export function validateBase(rows,ref){
 must(Array.isArray(rows)&&rows.length===1,'A2C_BASE_CACHE_UNKNOWN');const row=rows[0];
 const name=Object.keys(BASES).find(key=>BASES[key].ref===ref);must(name,'A2C_BASE_REFERENCE_NOT_APPROVED');
 // RepoDigests identify repository@digest, not repository:tag@digest. Never alter the SHA.
 const digest=ref.split('@')[1],repositories=name==='runtime'?['gcr.io/distroless/nodejs24-debian13']:['node','docker.io/library/node','index.docker.io/library/node'];
 const approved=new Set([ref,...repositories.map(repo=>repo+'@'+digest)]);
 must(row.Os==='linux'&&row.Architecture==='amd64'&&/^sha256:[a-f0-9]{64}$/.test(row.Id??'')&&Array.isArray(row.RepoDigests)&&row.RepoDigests.some(value=>approved.has(value)),'A2C_PINNED_BASE_IDENTITY_UNKNOWN');
 must(!row.Config?.Volumes&&!row.Config?.Healthcheck,'A2C_BASE_UNEXPECTED_VOLUMES_OR_HEALTHCHECK');return row.Id;
}
export function validateNodeProbe(value){
 must(value?.schema==='oldx.a2c.node.v1'&&value.uid===65532&&value.gid===65532,'A2C_BASE_PROBE_NOT_NONROOT');
 const policy=nodePolicy(value.node);must(policy.code===null,'A2C_'+(policy.code??'NODE_UNKNOWN'));return policy.node;
}
export async function validateProvenance({context,role,revision}){
 const path=resolve(context,'deployment/four-role/source-provenance.json'),raw=await readFile(path),p=JSON.parse(raw);
 must(p.role===role&&p.sourceRevision===revision&&p.inputs&&p.files,'A2C_PROVENANCE_CONTEXT');
 for(const [file,digest]of Object.entries(p.inputs)){
  must(/^(?:features|functions|scripts|deployment)\/[A-Za-z0-9_./-]+$/.test(file)&&!file.split('/').includes('..')&&/^[a-f0-9]{64}$/.test(digest),'A2C_PROVENANCE_SCOPE');
  const target=resolve(context,file);must(!(await lstat(target)).isSymbolicLink()&&await hashFile(target)===digest,'A2C_SOURCE_HASH_MISMATCH');
 }
 must(Object.keys(p.files).length>=10,'A2C_PROVENANCE_INCOMPLETE');return sha(raw);
}
async function privateBytes(path,limit){const s=await lstat(path);must(s.isFile()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077)&&s.size<=limit,'A2C_OLD_PROOF_PRIVATE_BOUND');return readFile(path);}
export async function verifySavedProofs(){
 // Saved old proofs only: no registry request, old runner, SDK or scan invocation.
 const dir='/root/oldx-h2au-recovery-20261129';
 for(const path of [dir,dir+'/proofs']){const s=await lstat(path);must(s.isDirectory()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077),'A2C_OLD_PROOF_DIRECTORY');}
 const parent=await privateBytes(dir+'/summary.json',131072),reservedIds=Object.values(OLD_PINS).map(x=>'sha256:'+x);
 must(sha(parent)==='909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1','A2C_OLD_PARENT_SHA');
 const snapshots={[dir+'/summary.json']:sha(parent)};
 for(const role of ROLES){const path=dir+'/proofs/'+role+'-child-manifest.json',raw=await privateBytes(path,524288);must(sha(raw)===OLD_PINS[role],'A2C_OLD_CHILD_SHA');
  const m=JSON.parse(raw);must(m.schemaVersion===2&&!m.manifests&&/^sha256:[a-f0-9]{64}$/.test(m.config?.digest??'')&&m.config.size>0&&m.config.size<=1048576&&Array.isArray(m.layers)&&m.layers.length>0,'A2C_OLD_MANIFEST_SCHEMA');snapshots[path]=sha(raw);reservedIds.push(m.config.digest);}
 const old='/root/oldx-four-role-consolidated-candidates-20261129.marker',raw=await privateBytes(old,4096),m=JSON.parse(raw);
 must(m.scope==='oldx.consolidated.local-candidates.v1'&&m.sourceRevision==='e1df69f822f98b45666628a6c1a13ed3e33a5e21','A2C_CONSUMED_A_MARKER_UNKNOWN');snapshots[old]=sha(raw);
 return {snapshots,reservedIds,proofCount:4,parentSha256:'909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1',historicalOnly:true};
}
export async function preserveSnapshots(snapshots){for(const [path,digest]of Object.entries(snapshots))must(await hashFile(path)===digest,'A2C_HISTORIC_EVIDENCE_CHANGED');}
export async function syncDirectory(path){const dir=await open(path,'r');try{await dir.sync();}finally{await dir.close();}}
export async function claimOnce(path,value){const file=await open(path,'wx',0o600);try{await file.writeFile(JSON.stringify(value)+'\n');await file.sync();}finally{await file.close();}await syncDirectory(dirname(path));}
export const WINDOWS_STORAGE_SCRIPT=String.raw`$ErrorActionPreference='Stop';try{$items=@(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' | ForEach-Object {Get-ItemProperty $_.PSPath} | Where-Object {$_.DistributionName -ceq 'OLDX-Ubuntu-24.04'});if($items.Count -ne 1){throw 'DISTRO'};$base=[string]$items[0].BasePath;$base=$base.Replace('\\?\','');$drive=[IO.Path]::GetPathRoot($base);if($drive -cne 'D:\'){throw 'DRIVE'};$disk=[IO.DriveInfo]::new('D:\');if(-not $disk.IsReady){throw 'NOT_READY'};$free=[long]$disk.AvailableFreeSpace;$total=[long]$disk.TotalSize;if($free -lt 25769803776 -or $total -le 0 -or $free -gt $total -or $total -gt 9007199254740991){throw 'CAPACITY'};[Console]::Write((@{schema='oldx.a2c.windows-storage.v2';status='PASS';phase='COMPLETE';distroMatchCount=$items.Count;distro='OLDX-Ubuntu-24.04';drive='D';driveReady=$true;freeBytes=$free;totalBytes=$total}|ConvertTo-Json -Compress));exit 0}catch{[Console]::Write('{"schema":"oldx.a2c.windows-storage.v2","status":"STOP","phase":"STOP","code":"WINDOWS_STORAGE_PROBE_FAILED"}');exit 1}`;
