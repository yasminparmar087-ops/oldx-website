// DEFAULT OFF: explicit NEW A2C owner approval only. Never calls Stage A/A2/H2AW runners.
import {readFile,writeFile,mkdir,lstat,stat,statfs,realpath,readdir,chmod} from 'node:fs/promises';
import {resolve,dirname,relative} from 'node:path';import {pathToFileURL} from 'node:url';import {randomBytes} from 'node:crypto';
import * as vm from 'node:vm';
import {ROLES} from './step05-four-role-package-policy.mjs';
import {prepareCandidateContext,materializeApp} from './step05-four-role-packaging.mjs';
import {boundedCommand,must,commandFailure} from './step05-four-role-candidate-support.mjs';
import {A2CSession,privateStore} from './step05-stage-a2c-session.mjs';
import {safeCode,npmFailure} from './step05-stage-a2c-evidence.mjs';
import {readWindowsStorage} from './step05-stage-a2c-windows-storage.mjs';
import {A2D_SCOPE,A2D_MARKER,A2D_BASES,validateApprovedPins,verifyConsumedA2C,acquirePinnedBases} from './step05-stage-a2d-bases.mjs';
import {A2E_SCOPE,A2E_MARKER,verifyA2DHistory,acquireA2EBases} from './step05-stage-a2e-bases.mjs';
import {A2F_SCOPE,A2F_MARKER,preflightA2F} from './step05-stage-a2f-control.mjs';
import {A2G_SCOPE,A2G_MARKER,preflightA2G} from './step05-stage-a2g-control.mjs';
import {A2H_SCOPE,A2H_MARKER,preflightA2H} from './step05-stage-a2h-control.mjs';
import {A2I_SCOPE,A2I_MARKER,preflightA2I} from './step05-stage-a2i-control.mjs';
import {A2J_SCOPE,A2J_MARKER,preflightA2J} from './step05-stage-a2j-control.mjs';
import {BUILDER_INSPECT_ARGS,verifyBuilderVariant} from './step05-builder-container-identity.mjs';
import {inspectPinnedBase,inspectPinnedBases} from './step05-pinned-base-reference.mjs';
import {SCOPE,MARKER,MIN_FREE,BASES,TOOL_PINS,sha,hashFile,hashToolTree,validateStorage,validateBase,validateProvenance,
 verifySavedProofs,preserveSnapshots,claimOnce,resolveLocalDocker,requireAbsentMarker} from './step05-stage-a2c-preflight.mjs';
export function parseApproval(args){
 must(args.length===5&&args[0]==='--execute-a2c-once'&&args[1]==='--approve-two-base-probes-and-four-source-checks'&&
  args[2]==='--approve-anonymous-locked-npm-and-pinned-build-reads'&&args[3]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[4]),'A2C_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');return args[4];
}
export async function readableSnapshot(root){
 const visit=async dir=>{for(const name of await readdir(dir)){
  const path=resolve(dir,name),s=await lstat(path);
  if(s.isSymbolicLink()){const rel=relative(root,await realpath(path));must(rel&&!rel.startsWith('..')&&!rel.startsWith('/'),'A2C_DEPENDENCY_LINK_ESCAPE');continue;}
  if(s.isDirectory()){await visit(path);await chmod(path,0o555);}else {must(s.isFile(),'A2C_SNAPSHOT_FILE_TYPE');await chmod(path,0o444);}
 }};await visit(root);await chmod(root,0o555);
}
export async function main(args){return runApprovedWorkflow(parseApproval(args),'A2C');}
// Fixed profiles reuse the pipeline under distinct markers and evidence directories.
export async function runApprovedWorkflow(approved,profile,{evidenceSha256}={}){
 must(['A2C','A2D','A2E','A2F','A2G','A2H','A2I','A2J'].includes(profile)&&/^[a-f0-9]{40}$/.test(approved),'A2D_WORKFLOW_SCOPE');
 const isA2J=profile==='A2J',isA2I=profile==='A2I',isA2H=profile==='A2H',isA2G=profile==='A2G',isA2F=profile==='A2F',isA2E=profile==='A2E',isA2D=profile!=='A2C';
 const usesPinnedLookup=isA2J||isA2I||isA2H||isA2G||isA2F||isA2E;
 const scope=isA2J?A2J_SCOPE:isA2I?A2I_SCOPE:isA2H?A2H_SCOPE:isA2G?A2G_SCOPE:isA2F?A2F_SCOPE:isA2E?A2E_SCOPE:isA2D?A2D_SCOPE:SCOPE;
 const marker=isA2J?A2J_MARKER:isA2I?A2I_MARKER:isA2H?A2H_MARKER:isA2G?A2G_MARKER:isA2F?A2F_MARKER:isA2E?A2E_MARKER:isA2D?A2D_MARKER:MARKER;
 const prefix='oldx-stage-'+profile.toLowerCase()+'-',root=await realpath(process.cwd());
 const afAdmission=isA2J?await preflightA2J({approved,root,evidenceSha256}):
  isA2I?await preflightA2I({approved,root,evidenceSha256}):
  isA2H?await preflightA2H({approved,root,evidenceSha256}):
  isA2G?await preflightA2G({approved,root}):isA2F?await preflightA2F({approved,root}):null;
 if(afAdmission&&!afAdmission.ready){console.log(JSON.stringify(afAdmission.report));process.exitCode=1;return;}
 must(typeof vm.SourceTextModule==='function','A2C_NODE_VM_FLAG_REQUIRED');
 must(process.platform==='linux'&&process.arch==='x64'&&process.getuid?.()===0&&process.versions.node==='24.22.3'&&process.env.WSL_DISTRO_NAME==='OLDX-Ubuntu-24.04','A2C_LOCAL_WSL_NODE_SCOPE');
 must(!['NODE_OPTIONS','NODE_PATH','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','BUILDX_BUILDER','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'].some(k=>process.env[k]),'A2C_UNEXPECTED_ENV');
 await requireAbsentMarker(marker);
 const git=async args=>{const r=await boundedCommand('/usr/bin/git',['--no-pager','-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null',...args],{cwd:root,limit:65536,timeout:15000});must(!commandFailure(r,'GIT'),'A2C_GIT_VERIFICATION');return r.stdout.trim();};
 must(await git(['branch','--show-current'])==='security-hardening-review'&&await git(['status','--porcelain'])==='','A2C_CLEAN_REVIEW_SOURCE_REQUIRED');
 must(await git(['config','--get','remote.origin.url'])==='https://github.com/yasminparmar087-ops/oldx-website.git','A2C_REPOSITORY_SCOPE');
 const revision=await git(['rev-parse','HEAD']);await git(['merge-base','--is-ancestor',approved,'HEAD']);
 await git(['diff','--exit-code',approved,'HEAD','--','scripts','features','functions','deployment','package.json','package-lock.json']);
 const checkSource=async()=>{must(await git(['rev-parse','HEAD'])===revision&&await git(['status','--porcelain'])==='','A2C_SOURCE_CHANGED');};
 if(!afAdmission)must(await hashFile(process.execPath)===TOOL_PINS.nodeSha256,'A2C_NODE_TOOL_SHA');
 const npmRoot=afAdmission?.npmRoot??resolve(dirname(process.execPath),'../lib/node_modules/npm');
 if(!afAdmission){const tree=await hashToolTree(npmRoot);must(tree.sha256===TOOL_PINS.npmTreeSha256&&tree.files===TOOL_PINS.npmFiles,'A2C_NPM_TOOL_TREE_SHA');}
 const docker=afAdmission?.docker??await resolveLocalDocker();
 const windows=()=>readWindowsStorage();
 const free=async path=>{const s=await statfs(path);must(s.type===0xef53,'A2C_NATIVE_EXT4_REQUIRED');return Number(s.bavail)*Number(s.bsize);};
 const physical=afAdmission?.physical??await windows();validateStorage(physical,await free('/root'),await free('/root'));
 must((await stat(root)).dev===(await stat('/root')).dev,'A2C_SOURCE_NOT_ON_VERIFIED_VHD');
 const proofs=afAdmission?.proofs??await verifySavedProofs();if(isA2D&&!afAdmission){validateApprovedPins();Object.assign(proofs.snapshots,await verifyConsumedA2C());}
 const a2eHistory=isA2E?await verifyA2DHistory():null;if(a2eHistory)Object.assign(proofs.snapshots,a2eHistory.snapshots);
 const attempt=randomBytes(12).toString('hex'),directory='/root/'+prefix+attempt;
 const save=await privateStore(directory),summary={scope,approvedCodeRevision:approved,sourceRevision:revision,phase:'SOURCE_CONTEXTS',status:'PREFLIGHT',production:'OFF',security:'HOLD',roles:{},preflight:{windowsStorageDiagnostic:physical.diagnostic,...(afAdmission?{markerFreeAdmission:afAdmission.report}:{})}};
 if(isA2H)summary.preflight.a2gEvidenceSha256=evidenceSha256;
 if(isA2I)summary.preflight.a2hBuilderCleanupSha256=evidenceSha256;
 if(isA2J)summary.preflight.a2iEvidenceSha256=evidenceSha256;
 if(isA2G||isA2H||isA2I||isA2J){await checkSource();await preserveSnapshots(proofs.snapshots);must(await hashFile(docker.path)===docker.sha256,profile+'_DOCKER_BINARY_CHANGED');}
 await claimOnce(marker,{scope,attempt,approvedCodeRevision:approved,sourceRevision:revision});
 const contexts={},apps={},env={PATH:process.env.PATH,HOME:directory,NODE_ENV:'production',CI:'true'};
 let session;
 try{
  for(const role of ROLES){contexts[role]=await prepareCandidateContext({root,role,target:directory+'/'+role+'-context',sourceRevision:revision});
   must(await validateProvenance({context:contexts[role].context,role,revision})===contexts[role].provenanceSha256,'A2C_CONTEXT_PROVENANCE_SHA');
   await readableSnapshot(contexts[role].context);
   apps[role]=directory+'/'+role+'-app';await materializeApp({context:contexts[role].context,role,target:apps[role]});}
  await checkSource();await mkdir(directory+'/docker-client',{mode:0o700});await writeFile(directory+'/docker-client/config.json','{"auths":{}}\n',{flag:'wx',mode:0o600});
  const dockerEnv={PATH:process.env.PATH,HOME:directory,DOCKER_CONFIG:directory+'/docker-client',DOCKER_BUILDKIT:'1'};
  summary.preflight.dockerCliSha256=docker.sha256;
  session=new A2CSession({directory,attempt,revision,save,profile,command:(args,options)=>boundedCommand(docker.path,args,{...options,env:dockerEnv})});summary.roles=session.matrix;
  let dockerRoot=afAdmission?.dockerRoot;
  if(!afAdmission){const local=JSON.parse(await session.need(['context','inspect'],'CONTEXT'));
  must(local.length===1&&local[0].Endpoints?.docker?.Host==='unix:///var/run/docker.sock','A2C_LOCAL_DOCKER_SOCKET_ONLY');
  const info=JSON.parse(await session.need(['info','--format','{{json .}}'],'ENGINE'));
  must(info.OSType==='linux'&&['amd64','x86_64'].includes(info.Architecture)&&typeof info.DockerRootDir==='string'&&info.DockerRootDir.startsWith('/'),'A2C_NATIVE_DOCKER_ENGINE_REQUIRED');
  dockerRoot=await realpath(info.DockerRootDir);const diskState=await stat(dockerRoot);
  must(diskState.isDirectory()&&diskState.uid===0&&!(diskState.mode&0o022),'A2C_DOCKER_DATA_OWNER_MODE');}
  const storage=async()=>{const result=await windows();return {...validateStorage(result,await free('/root'),await free(dockerRoot),(await stat('/root')).dev===(await stat(dockerRoot)).dev),diagnostic:result.diagnostic};};
  summary.preflight.storage=afAdmission?.storage??await storage();
  if(afAdmission)summary.preflight.baseAcquisition=afAdmission.bases;
  else if(isA2D){
   summary.phase='PINNED_BASE_ACQUISITION';summary.preflight.baseAcquisitionRecords={};await save('summary',summary);
   const acquire=isA2E?acquireA2EBases:acquirePinnedBases;
   summary.preflight.baseAcquisition=await acquire({directory,save,budget:()=>session.budget(),historical:a2eHistory,
    command:(args,options)=>boundedCommand(docker.path,args,{...options,env:dockerEnv}),onRecord:(key,value)=>{summary.preflight.baseAcquisitionRecords[key]=value;},
    beforeDownload:async()=>{await checkSource();await preserveSnapshots(proofs.snapshots);summary.preflight.storage=await storage();must(await hashFile(docker.path)===docker.sha256,'A2D_DOCKER_BINARY_CHANGED');}});
   summary.preflight.storage=await storage();
  }
  const bases={};summary.phase='PINNED_CACHED_BASES';summary.preflight.baseProbes={};session.reservedIds=new Set(proofs.reservedIds);
  if(isA2J){
   for(const [name,{base,probe}]of Object.entries(afAdmission.reusedBaseProbes)){
    bases[name]=base;summary.preflight.baseProbes[name]=probe;summary.preflight[name+'Node']=base.node;
    session.reservedIds.add(base.id);
   }
   summary.preflight.baseProbeMode='REVERIFIED_A2I_SAVED_PROBES';
  }else for(const [name,base]of Object.entries(BASES)){
   let id,identity,builderProof;
   if(isA2I&&name==='builder'){
    builderProof=verifyBuilderVariant(await session.call(BUILDER_INSPECT_ARGS,'builder-BASE-IDENTITY'),summary.preflight.baseAcquisition.builder.id);
    identity=builderProof;id=builderProof.id;
   }else if(usesPinnedLookup){identity=await inspectPinnedBase((a,stage)=>session.call(a,stage),name,summary.preflight.baseAcquisition[name].id,name+'-BASE-IDENTITY');id=identity.expectedImageId;}
   else id=validateBase(JSON.parse(await session.need(['image','inspect',...(isA2D?['--platform','linux/amd64']:[]),isA2D?A2D_BASES[name].ref:base.ref],name+'-BASE-IDENTITY')),base.ref);
   if(isA2D)must(id===summary.preflight.baseAcquisition[name].id,'A2D_BASE_ID_DRIFT');session.reservedIds.add(id);
   const result=await session.container({key:'base-'+name,role:'base-'+name,image:id,...(identity?{dockerLookupRef:identity.dockerLookupRef}:{}),kind:'node',builderProof,nodePath:base.node,args:['-e',"console.log(JSON.stringify({schema:'oldx.a2c.node.v1',node:process.versions.node,uid:process.getuid(),gid:process.getgid()}))"]});
   await save('base-'+name+'-result',result);summary.preflight.baseProbes[name]=result;
   must(result.status==='PASS'&&result.cleanup==='REMOVED',result.primaryFailure??'A2C_'+name.toUpperCase()+'_BASE_PROBE_STOP');
   bases[name]={id,node:result.result,...(identity?{dockerLookupRef:identity.dockerLookupRef,expectedImageId:identity.expectedImageId}:{})};summary.preflight[name+'Node']=result.result;
  }
  summary.phase='ISOLATED_LOCKED_DEPENDENCIES';summary.preflight.dependencies={};
  await writeFile(directory+'/npm-user.npmrc','',{flag:'wx',mode:0o600});await writeFile(directory+'/npm-global.npmrc','',{flag:'wx',mode:0o600});
  for(const role of ['mediator','backend']){
   session.budget();const result=await boundedCommand(process.execPath,[resolve(npmRoot,'bin/npm-cli.js'),'ci','--prefix',apps[role],'--prefer-offline','--ignore-scripts','--omit=dev','--omit=optional',
    '--no-audit','--no-fund','--no-update-notifier','--fetch-retries=0','--fetch-timeout=15000','--loglevel=error','--registry=https://registry.npmjs.org',
    '--userconfig',directory+'/npm-user.npmrc','--globalconfig',directory+'/npm-global.npmrc','--cache',directory+'/npm-cache','--logs-dir',directory+'/npm-logs'],{cwd:apps[role],env,timeout:180000,limit:1048576});
   await save(role+'-locked-dependencies',result,true);summary.preflight.dependencies[role]=npmFailure(result);must(!commandFailure(result,'NPM_CI'),'A2C_'+role.toUpperCase()+'_LOCKED_NPM_STOP');
  }
  summary.phase='ALL_FOUR_SOURCE_IMPORTS';summary.preflight.sourceImports={};summary.preflight.sourceChecks={};
  for(const role of ROLES){await readableSnapshot(apps[role]);
   const result=await session.container({key:'source-'+role,role,image:bases.runtime.id,...(usesPinnedLookup?{dockerLookupRef:bases.runtime.dockerLookupRef}:{}),kind:'source',mount:apps[role],nodePath:BASES.runtime.node,
    args:['scripts/step05-four-role-image-import-check.mjs',role],node:bases.runtime.node,files:contexts[role].files});
   await save(role+'-source-result',result);summary.preflight.sourceChecks[role]=result;
   must(result.status==='PASS'&&result.cleanup==='REMOVED',result.primaryFailure??'A2C_'+role.toUpperCase()+'_SOURCE_PREFLIGHT_STOP');summary.preflight.sourceImports[role]=result.result;
  }
  session.beforeBuild=async role=>{
   await checkSource();await preserveSnapshots(proofs.snapshots);summary.preflight.storage=await storage();
   must(await hashFile(docker.path)===docker.sha256,'A2C_DOCKER_BINARY_CHANGED');
   must(await validateProvenance({context:contexts[role].context,role,revision})===contexts[role].provenanceSha256,'A2C_CONTEXT_CHANGED');
   if(usesPinnedLookup)await inspectPinnedBases((a,stage)=>session.call(a,stage),bases,role);
   else for(const [name,base]of Object.entries(BASES))must(validateBase(JSON.parse(await session.need(['image','inspect',...(isA2D?['--platform','linux/amd64']:[]),isA2D?A2D_BASES[name].ref:base.ref],role+'-'+name+'-RECHECK')),base.ref)===bases[name].id,'A2C_BASE_ID_DRIFT');
   summary.phase=role==='mediator'?'MEDIATOR_CANARY':'CONDITIONAL_'+role.toUpperCase();await save('summary',summary);
  };
  session.authorizeCandidates({sourceRevision:revision,contexts,bases,sourceChecks:summary.preflight.sourceChecks,storage:summary.preflight.storage,dependencies:summary.preflight.dependencies,proofs});
  await session.candidates(contexts);summary.status='ALL_FOUR_LOCAL_OFF_PASS_SECURITY_HOLD';summary.phase='COMPLETE';
 }catch(error){summary.status='STOP_NO_RETRY';summary.failure=safeCode(error);}
 finally{
  try{await preserveSnapshots(proofs.snapshots);}catch(error){summary.status='STOP_NO_RETRY';summary.historyCheck=safeCode(error);}
  await save('summary',summary);
 }
 console.log(JSON.stringify({...summary,summarySha256:sha(await readFile(directory+'/summary.json'))}));process.exitCode=summary.status==='ALL_FOUR_LOCAL_OFF_PASS_SECURITY_HOLD'?0:1;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{await main(process.argv.slice(2));}catch(error){console.log(JSON.stringify({scope:SCOPE,status:'STOP',code:safeCode(error),execution:'NOT_ASSERTED_CHECK_PRESERVED_A2C_MARKER',production:'OFF',security:'HOLD'}));process.exitCode=1;}
}
