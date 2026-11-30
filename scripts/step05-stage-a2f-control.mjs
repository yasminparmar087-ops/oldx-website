// Source-only prepared controls. All host/Docker access requires an explicit caller.
import {readFile,lstat,stat,statfs,realpath} from 'node:fs/promises';import {resolve,dirname} from 'node:path';
import * as vm from 'node:vm';
import {boundedCommand,must,plainMap,emptyMap,verifyContainer,verifySessionPolicy,confirmedContainerAbsent} from './step05-four-role-candidate-support.mjs';
import {strictJSONObject,validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
import {TOOL_PINS,hashFile,hashToolTree,sha,claimOnce,resolveLocalDocker,requireAbsentMarker,verifySavedProofs,preserveSnapshots,validateStorage} from './step05-stage-a2c-preflight.mjs';
import {readWindowsStorage} from './step05-stage-a2c-windows-storage.mjs';
import {A2D_BASES,validateDockerPlatformAPI,validateApprovedPins} from './step05-stage-a2d-bases.mjs';
import {verifyA2EImage} from './step05-stage-a2e-bases.mjs';import {auditFourRoles} from './step05-four-role-source-audit.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
export const A2F_SCOPE='oldx.stage-a2f.cached-bases.mediator-first.v1',A2F_MARKER='/root/.oldx-step05-stage-a2f-once-20261130';
export const CLEANUP_SCOPE='oldx.a2e.exact-stopped-cleanup.v1',CLEANUP_MARKER='/root/.oldx-step05-a2e-stopped-cleanup-once-20261130',CLEANUP_DIRECTORY='/root/oldx-a2e-stopped-cleanup-20261130';
// Exact tuple read ONCE from both saved A2E inspect records; no new Docker audit.
export const CLEANUP_TARGET=Object.freeze({containerId:'98c24b299c5ef419f430db0cb5d0e624ceb62bf80b12f22be3c3d10b44f00275',image:'sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec',attempt:'27ad6a71db73b1fd42c8edfd',sourceRevision:'73ee3a2fa2a21e5d5ce1b001934e0599ada13ac0',name:'/oldx-a2e-base-runtime-27ad6a71db73b1fd42c8edfd',scope:'oldx.stage-a2e.builder-only.mediator-first.v1',role:'base-runtime'});
export const CLEANUP_PLAN_SHA256=sha(JSON.stringify(CLEANUP_TARGET));
export const NODE_ARGS=Object.freeze(['-e',"console.log(JSON.stringify({schema:'oldx.a2c.node.v1',node:process.versions.node,uid:process.getuid(),gid:process.getgid()}))"]);
const EVIDENCE='/root/oldx-stage-a2e-'+CLEANUP_TARGET.attempt;
export async function privateJSON(path,limit=1048576){const s=await lstat(path);must(s.isFile()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077)&&s.size<=limit,'A2F_PRIVATE_EVIDENCE_BOUND');const raw=await readFile(path);must(raw.length<=limit,'A2F_PRIVATE_EVIDENCE_BOUND');return {value:strictJSONObject(raw.toString()),sha256:sha(raw)};}
export async function readA2FHistory(){
 const snapshots={};for(const [suffix,scope,approval]of [
  ['a2c-once-20261129','oldx.stage-a2c.mediator-first.v1','5c89b88e2838d0dc2a35642fd87fe097d310ba01'],
  ['a2d-once-20261130','oldx.stage-a2d.pinned-bases.mediator-first.v1','09361e6012d8112e1aa2b34f6d31d2e3ed2a714c'],
  ['a2e-once-20261130',CLEANUP_TARGET.scope,'e19abeeb3dd955c45c1e37bb38cee7f58fd0db43']]){
  const path='/root/.oldx-step05-stage-'+suffix,{value:v,sha256}=await privateJSON(path,4096);must(v.scope===scope&&v.approvedCodeRevision===approval&&/^[a-f0-9]{24}$/.test(v.attempt??'')&&/^[a-f0-9]{40}$/.test(v.sourceRevision??''),'A2F_OLD_MARKER_UNKNOWN');
  if(suffix.startsWith('a2e'))must(v.attempt===CLEANUP_TARGET.attempt&&v.sourceRevision===CLEANUP_TARGET.sourceRevision,'A2F_A2E_MARKER_DRIFT');snapshots[path]=sha256;
 }
 const dir=await lstat(EVIDENCE);must(dir.isDirectory()&&!dir.isSymbolicLink()&&dir.uid===0&&!(dir.mode&0o077),'A2F_HISTORY_DIRECTORY');
 const {value:s,sha256}=await privateJSON(EVIDENCE+'/summary.json');snapshots[EVIDENCE+'/summary.json']=sha256;
 must(s.scope===CLEANUP_TARGET.scope&&s.sourceRevision===CLEANUP_TARGET.sourceRevision&&s.status==='STOP_NO_RETRY'&&s.phase==='PINNED_CACHED_BASES'&&s.failure==='A2C_ISOLATION_UNKNOWN'&&['mediator','gateway','backend','reader'].every(r=>s.roles?.[r]?.status==='NOT_ATTEMPTED'),'A2F_OLD_SUMMARY_STATE');
 const bases=s.preflight?.baseAcquisition;for(const key of ['runtime','builder'])must(/^sha256:[a-f0-9]{64}$/.test(bases?.[key]?.id??'')&&bases[key].repositoryDigest===A2D_BASES[key].ref&&bases[key].platform==='linux/amd64','A2F_OLD_BASE_IDENTITY');
 must(bases.runtime.id===CLEANUP_TARGET.image,'A2F_SAVED_RUNTIME_ID_DRIFT');
 const config=EVIDENCE+'/docker-client/config.json',{value:v,sha256:configSha}=await privateJSON(config,4096),cd=await lstat(dirname(config));
 must(cd.isDirectory()&&!cd.isSymbolicLink()&&cd.uid===0&&!(cd.mode&0o077)&&Object.keys(v).length===1&&plainMap(v.auths)&&emptyMap(v.auths),'A2F_READONLY_DOCKER_CONFIG');snapshots[config]=configSha;
 return {snapshots,bases,dockerEnv:{PATH:process.env.PATH,HOME:EVIDENCE,DOCKER_CONFIG:dirname(config)}};
}
export async function sourceIdentity(approved,root=process.cwd()){
 must(/^[a-f0-9]{40}$/.test(approved),'A2F_APPROVED_SHA');root=await realpath(root);
 must(process.platform==='linux'&&process.arch==='x64'&&process.getuid?.()===0&&process.versions.node==='24.22.3'&&process.env.WSL_DISTRO_NAME==='OLDX-Ubuntu-24.04','A2F_LOCAL_WSL_NODE_SCOPE');
 must(!['NODE_OPTIONS','NODE_PATH','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','BUILDX_BUILDER','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'].some(k=>process.env[k]),'A2F_UNEXPECTED_ENV');
 const git=async args=>{const r=await boundedCommand('/usr/bin/git',['--no-pager','-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null',...args],{cwd:root,env:{...process.env,GIT_OPTIONAL_LOCKS:'0'},limit:65536,timeout:15000});validateProcessCompletion(r,{limit:65536});return r.stdout.trim();};
 must(await git(['branch','--show-current'])==='security-hardening-review'&&await git(['status','--porcelain'])===''&&await git(['config','--get','remote.origin.url'])==='https://github.com/yasminparmar087-ops/oldx-website.git','A2F_CLEAN_REVIEW_SOURCE_REQUIRED');
 const revision=await git(['rev-parse','HEAD']);await git(['merge-base','--is-ancestor',approved,'HEAD']);await git(['diff','--exit-code',approved,'HEAD','--','scripts','features','functions','deployment','package.json','package-lock.json']);
 must(await hashFile(process.execPath)===TOOL_PINS.nodeSha256,'A2F_NODE_TOOL_SHA');const docker=await resolveLocalDocker();
 return {root,revision,docker,checkSource:async()=>{must(await git(['rev-parse','HEAD'])===revision&&await git(['status','--porcelain'])==='','A2F_SOURCE_CHANGED');}};
}
export function readOnlyDocker(docker,env,transport=boundedCommand){return async(args)=>{
 const target=args.at(-1),inspect=args[0]==='image'&&args[1]==='inspect'&&args[2]==='--platform'&&args[3]==='linux/amd64'&&args.length===5&&(/^sha256:[a-f0-9]{64}$/.test(target)||Object.values(A2D_BASES).some(x=>x.ref===target));
 must(inspect||JSON.stringify(args)===JSON.stringify(['context','inspect'])||JSON.stringify(args)===JSON.stringify(['version','--format','{{json .}}'])||JSON.stringify(args)===JSON.stringify(['info','--format','{{json .}}'])||JSON.stringify(args)===JSON.stringify(['container','inspect',CLEANUP_TARGET.containerId]),'A2F_READONLY_VERB_DENIED');
 return transport(docker.path,args,{env,timeout:30000,limit:1048576});};}
function objectResult(result){validateProcessCompletion(result,{limit:1048576});return strictJSONObject(result.stdout);}
export async function localDaemon(call){const r=await call(['context','inspect']);validateProcessCompletion(r,{limit:1048576});const rows=JSON.parse(r.stdout);strictJSONObject('{"rows":'+r.stdout+'}');must(Array.isArray(rows)&&rows.length===1&&rows[0].Endpoints?.docker?.Host==='unix:///var/run/docker.sock','A2F_LOCAL_DAEMON_REQUIRED');return objectResult(await call(['info','--format','{{json .}}']));}
export function verifyStoppedCleanupTarget(state){
 must(state?.Name===CLEANUP_TARGET.name,'A2F_CLEANUP_NAME_DRIFT');
 verifyContainer(state,{id:CLEANUP_TARGET.containerId,image:CLEANUP_TARGET.image,attempt:CLEANUP_TARGET.attempt,role:CLEANUP_TARGET.role});
 verifySessionPolicy(state,{scope:CLEANUP_TARGET.scope,source:CLEANUP_TARGET.sourceRevision,nodePath:'/nodejs/bin/node',args:NODE_ARGS});
 must(state.State?.Running===false&&state.State.Paused===false&&state.State.Restarting===false&&state.State.Dead===false&&state.State.OOMKilled===false&&state.State.ExitCode===0&&['created','exited'].includes(state.State.Status),'A2F_CLEANUP_NOT_SAFE_STOPPED');return state;
}
export function inspectOne(result){validateProcessCompletion(result,{limit:1048576});const rows=JSON.parse(result.stdout);must(Array.isArray(rows)&&rows.length===1,'A2F_INSPECT_ROWS');strictJSONObject('{"rows":'+result.stdout+'}');return rows[0];}
export function validateCleanupReceipt(v){must(v?.scope===CLEANUP_SCOPE&&v.status==='REMOVED_ABSENCE_CONFIRMED'&&v.planSha256===CLEANUP_PLAN_SHA256&&v.containerId===CLEANUP_TARGET.containerId&&v.production==='OFF'&&v.security==='HOLD'&&/^[a-f0-9]{40}$/.test(v.approvedSource??'')&&/^[a-f0-9]{40}$/.test(v.sourceRevision??''),'A2F_CLEANUP_RECEIPT_REQUIRED');return v;}
export async function verifyCleanupEvidence({directory=CLEANUP_DIRECTORY,marker=CLEANUP_MARKER}={}){
 const ds=await lstat(directory);must(ds.isDirectory()&&!ds.isSymbolicLink()&&ds.uid===0&&!(ds.mode&0o077),'A2F_CLEANUP_EVIDENCE_DIRECTORY');
 const paths=[marker,directory+'/summary.json',directory+'/remove.json',directory+'/after-remove.json'],entries=await Promise.all(paths.map(p=>privateJSON(p))),[m,s,r,a]=entries.map(x=>x.value);
 validateCleanupReceipt(s);must(m.scope===CLEANUP_SCOPE&&m.planSha256===CLEANUP_PLAN_SHA256&&m.containerId===CLEANUP_TARGET.containerId&&m.approvedSource===s.approvedSource&&m.sourceRevision===s.sourceRevision,'A2F_CLEANUP_MARKER_RECEIPT_DRIFT');
 validateProcessCompletion(r,{limit:1048576});must(r.stdout.trim()===CLEANUP_TARGET.containerId&&confirmedContainerAbsent(a,CLEANUP_TARGET.containerId),'A2F_CLEANUP_EVIDENCE_UNCONFIRMED');return Object.fromEntries(paths.map((p,i)=>[p,entries[i].sha256]));
}
export function staticAuditSummary(audit){return audit.matrix.map(x=>({role:x.role,passed:x.passed,sourceImports:x.sourceImports,copyInputs:x.copyInputs,codes:[...new Set((x.errors??[]).map(e=>e.code).filter(c=>typeof c==='string'&&/^[A-Z0-9_]{1,80}$/.test(c)))].sort()}));}
export async function preflightA2F({approved,root=process.cwd()}={}){
 // NO mkdir/write/claim/install/pull/create/start/build/scan. Even failure leaves marker absent.
 await requireAbsentMarker(A2F_MARKER);const identity=await sourceIdentity(approved,root);must(typeof vm.SourceTextModule==='function','A2F_VM_FLAG_REQUIRED');
 const history=await readA2FHistory(),proofs=await verifySavedProofs();Object.assign(proofs.snapshots,history.snapshots);validateApprovedPins();
 const npmRoot=resolve(dirname(process.execPath),'../lib/node_modules/npm'),tree=await hashToolTree(npmRoot);must(tree.sha256===TOOL_PINS.npmTreeSha256&&tree.files===TOOL_PINS.npmFiles,'A2F_NPM_TREE_SHA');
 const audit=await auditFourRoles({root:identity.root});if(!audit.passed)return {...identity,ready:false,report:{scope:A2F_SCOPE,mode:'READ_ONLY_MARKER_FREE',passed:false,blocker:'A2F_STATIC_FOUR_ROLE_AUDIT_FAILED',sourceAudit:staticAuditSummary(audit),production:'OFF',security:'HOLD'}};
 const call=readOnlyDocker(identity.docker,history.dockerEnv),info=await localDaemon(call);validateDockerPlatformAPI(await call(['version','--format','{{json .}}']));
 must(info.OSType==='linux'&&['amd64','x86_64'].includes(info.Architecture)&&typeof info.DockerRootDir==='string'&&info.DockerRootDir.startsWith('/'),'A2F_NATIVE_DOCKER_REQUIRED');
 const dockerRoot=await realpath(info.DockerRootDir),s=await stat(dockerRoot);must(s.isDirectory()&&s.uid===0&&!(s.mode&0o022),'A2F_DOCKER_DATA_OWNER_MODE');
 const free=async p=>{const f=await statfs(p);must(f.type===0xef53,'A2F_NATIVE_EXT4_REQUIRED');return Number(f.bavail)*Number(f.bsize);};
 const physical=await readWindowsStorage(),storage=validateStorage(physical,await free('/root'),await free(dockerRoot),(await stat('/root')).dev===s.dev);
 must((await stat(identity.root)).dev===(await stat('/root')).dev,'A2F_SOURCE_NOT_ON_VERIFIED_VHD');
 const bases={};for(const key of ['runtime','builder'])bases[key]=verifyA2EImage(await call(['image','inspect','--platform','linux/amd64',history.bases[key].id]),key,history.bases[key].id);
 const old=await call(['container','inspect',CLEANUP_TARGET.containerId]);let cleanupReady=false;
 if(confirmedContainerAbsent(old,CLEANUP_TARGET.containerId)){Object.assign(proofs.snapshots,await verifyCleanupEvidence());cleanupReady=true;}
 else verifyStoppedCleanupTarget(inspectOne(old));
 await identity.checkSource();await preserveSnapshots(proofs.snapshots);must(await hashFile(identity.docker.path)===identity.docker.sha256,'A2F_DOCKER_BINARY_DRIFT');
 return {...identity,approved,history,proofs,npmRoot,physical,free,dockerRoot,storage,bases,ready:cleanupReady,report:{scope:A2F_SCOPE,mode:'READ_ONLY_MARKER_FREE',passed:cleanupReady,blocker:cleanupReady?null:'EXACT_A2E_CLEANUP_REQUIRED',sourceRevision:identity.revision,sourceAudit:staticAuditSummary(audit),storage,bases,production:'OFF',security:'HOLD',imageRuntime:'NOT_VERIFIED'}};
}
export async function cleanupStoppedTarget({command,save,directory=CLEANUP_DIRECTORY,marker=CLEANUP_MARKER,approved,sourceRevision,checkSource,checkDocker}={}){
 await requireAbsentMarker(marker);const summary={scope:CLEANUP_SCOPE,planSha256:CLEANUP_PLAN_SHA256,containerId:CLEANUP_TARGET.containerId,approvedSource:approved,sourceRevision,status:'STOP_NO_RETRY',production:'OFF',security:'HOLD'};
 try{const inspected=await command(['container','inspect',CLEANUP_TARGET.containerId]);await save('immediate-before',inspected,true);verifyStoppedCleanupTarget(inspectOne(inspected));
  await checkSource();await checkDocker();await save('summary',summary);await claimOnce(marker,{scope:CLEANUP_SCOPE,planSha256:CLEANUP_PLAN_SHA256,containerId:CLEANUP_TARGET.containerId,approvedSource:approved,sourceRevision});
  const removed=await command(['container','rm',CLEANUP_TARGET.containerId]);await save('remove',removed,true);validateProcessCompletion(removed,{limit:1048576});must(removed.stdout.trim()===CLEANUP_TARGET.containerId,'A2F_CLEANUP_REMOVE_ACK_UNKNOWN');
  const absent=await command(['container','inspect',CLEANUP_TARGET.containerId]);await save('after-remove',absent,true);must(confirmedContainerAbsent(absent,CLEANUP_TARGET.containerId),'A2F_CLEANUP_ABSENCE_UNKNOWN');summary.status='REMOVED_ABSENCE_CONFIRMED';
 }catch(error){summary.failure=safeCode(error);}
 await save('summary',summary);return summary;
}
