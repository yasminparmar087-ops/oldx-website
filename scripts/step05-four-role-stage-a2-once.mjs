// DEFAULT OFF. Future owner-approved LOCAL candidates ONLY, never a registry/scan/cloud runner.
// Does not import or resume any consumed H2A* operation.
import {readFile,writeFile,mkdir,lstat,statfs} from 'node:fs/promises';
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';import {randomBytes,createHash} from 'node:crypto';
import {inspectStageA,withReportHash} from './step05-stage-a-build-receipts.mjs';
export const A2_EXECUTION_RELEASED=false; // Actual shared Stage A cause remains unclassified.
import {ROLES,entrypoint} from './step05-four-role-package-policy.mjs';
import {prepareCandidateContext} from './step05-four-role-packaging.mjs';
import {inspectExistingLog,HISTORIC_DIR} from './step05-four-role-existing-log.mjs';
import {boundedCommand,must,commandFailure,verifyContainer,verifyOffProbe,PROBE,primaryWithCleanup} from './step05-four-role-candidate-support.mjs';
const MARKER='/root/oldx-four-role-stage-a2-candidates-20261129.marker';
const sha=b=>createHash('sha256').update(b).digest('hex');
export function parseApproval(args){
 must(args.length===4&&args[0]==='--execute-stage-a2-once'&&args[1]==='--approve-pinned-base-and-locked-npm-reads'&&args[2]==='--expected-revision'&&/^[a-f0-9]{40}$/.test(args[3]),'DEFAULT_OFF_OWNER_APPROVAL_REQUIRED');
 return args[3];
}
export async function main(args){
 const revision=parseApproval(args),root=process.cwd();
 must(A2_EXECUTION_RELEASED,'A2_BUILD_BLOCKED_EXACT_STAGE_A_CAUSE_UNKNOWN');
 must(process.platform==='linux'&&process.arch==='x64'&&process.getuid?.()===0&&/^24\./.test(process.versions.node),'NATIVE_LINUX_NODE24_ROOT_REQUIRED');
 must(!['NODE_OPTIONS','NODE_PATH','DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','BUILDX_BUILDER','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'].some(k=>process.env[k]),'UNEXPECTED_EXECUTION_ENV');
 try{await lstat(MARKER);throw Error('CONSUMED');}catch(e){must(e.code==='ENOENT','ONE_SHOT_ALREADY_EXISTS_OR_UNKNOWN');}
 const git=async args=>{const r=await boundedCommand('git',args,{cwd:root});must(!commandFailure(r,'SOURCE_GIT'),'SOURCE_GIT_STOP');return r.stdout.trim();};
 must(await git(['branch','--show-current'])==='security-hardening-review'&&await git(['rev-parse','HEAD'])===revision&&await git(['status','--porcelain'])==='','CLEAN_EXACT_REVIEW_SOURCE_REQUIRED');
 must(await git(['config','--get','remote.origin.url'])==='https://github.com/yasminparmar087-ops/oldx-website.git','SOURCE_REMOTE_SCOPE');
 const disk=await statfs('/root');must(Number(disk.bavail)*Number(disk.bsize)>=24*1024**3,'STOP_DISK_BELOW_24_GIB');
 const historic=await inspectExistingLog({sourceRoot:root}); // Existing private bytes only, no SDK/Docker.
 const protectedHashes={};for(const name of ['summary.json','mediator-runtime.json'])protectedHashes[name]=sha(await readFile(HISTORIC_DIR+'/'+name));
 const attempt=randomBytes(12).toString('hex'),evidence='/root/oldx-four-role-stage-a2-candidates-'+attempt;
 await mkdir(evidence,{mode:0o700});const contexts={};
 await mkdir(evidence+'/docker-client',{mode:0o700});await writeFile(evidence+'/docker-client/config.json','{"auths":{}}\n',{flag:'wx',mode:0o600});
 // No inherited Docker credential helper, OAuth cache, proxy or SDK launcher.
 const dockerEnv={PATH:process.env.PATH,HOME:evidence,DOCKER_CONFIG:evidence+'/docker-client',DOCKER_BUILDKIT:'1'};
 const summary={scope:'oldx.consolidated.stage-a2-candidates.v1',sourceRevision:revision,historic,roles:Object.fromEntries(ROLES.map(role=>[role,{image:'NOT_BUILT',startup:'NOT_ATTEMPTED',cleanup:'NOT_CREATED'}])),outcome:'SOURCE_PREFLIGHT',security:'HOLD',production:'OFF',diskMinimumGiB:24};
 const save=async()=>writeFile(evidence+'/summary.json',JSON.stringify(summary,null,2)+'\n',{mode:0o600});
 const command=async(args,stage,options={})=>{
  const result=await boundedCommand('docker',args,{...options,env:dockerEnv});
  // Raw Docker output remains private, bounded, and is never returned to GitHub.
  await writeFile(evidence+'/'+stage+'.json',JSON.stringify(result),{flag:'wx',mode:0o600});
  const failure=commandFailure(result,stage);must(!failure,failure);return result.stdout;
 };
 for(const role of ROLES)contexts[role]=await prepareCandidateContext({root,role,target:evidence+'/'+role+'-context',sourceRevision:revision});
 const context=JSON.parse(await command(['context','inspect'],'DOCKER_CONTEXT'));
 must(context.length===1&&context[0].Endpoints?.docker?.Host==='unix:///var/run/docker.sock','LOCAL_DOCKER_SOCKET_ONLY');
 const info=JSON.parse(await command(['info','--format','{{json .}}'],'DOCKER_INFO'));
 must(info.OSType==='linux'&&['x86_64','amd64'].includes(info.Architecture),'LINUX_AMD64_DAEMON_REQUIRED');
 must(typeof info.DockerRootDir==='string'&&info.DockerRootDir.startsWith('/'),'DOCKER_DISK_UNKNOWN');
 const dockerDisk=await statfs(info.DockerRootDir);must(Number(dockerDisk.bavail)*Number(dockerDisk.bsize)>=24*1024**3,'STOP_DOCKER_DISK_BELOW_24_GIB');
 must(await git(['rev-parse','HEAD'])===revision&&await git(['status','--porcelain'])==='','SOURCE_CHANGED_DURING_PREFLIGHT');
 await writeFile(MARKER,JSON.stringify({attempt,sourceRevision:revision,scope:summary.scope})+'\n',{flag:'wx',mode:0o600});
 summary.outcome='ATTEMPTED';await save();
 try{
  for(const role of ROLES){
   const receipt={image:'NOT_BUILT',startup:'NOT_RUN',cleanup:'NOT_CREATED',primaryFailure:null,provenanceSha256:contexts[role].provenanceSha256};summary.roles[role]=receipt;
   const tag='oldx-local-repair-'+role+':'+attempt,name='oldx-local-repair-'+role+'-'+attempt;
   let id,image,owned=false,stopped=false,unknown=false;
   try{
    await command(['build','--progress=plain','--pull=false','--platform','linux/amd64','--label','oldx.repair.attempt='+attempt,'--label','oldx.repair.role='+role,
     '-f','deployment/four-role/Dockerfile.'+role,'-t',tag,'.'],role+'-BUILD',{cwd:contexts[role].context,timeout:1200000});
    const images=JSON.parse(await command(['image','inspect',tag],role+'-IMAGE_INSPECT'));must(images.length===1,'IMAGE_INSPECT_AMBIGUOUS');
    const im=images[0];image=im.Id;must(/^sha256:[a-f0-9]{64}$/.test(image)&&im.Os==='linux'&&im.Architecture==='amd64'&&
     im.Config?.Labels?.['oldx.repair.attempt']===attempt&&im.Config?.Labels?.['oldx.repair.role']===role&&
     JSON.stringify(im.Config.Entrypoint)===JSON.stringify(['/nodejs/bin/node'])&&JSON.stringify(im.Config.Cmd)===JSON.stringify([entrypoint(role)])&&
     im.Config.WorkingDir==='/app'&&im.Config.User==='65532:65532'&&im.Config.StopSignal==='SIGTERM'&&!im.Config.Volumes&&im.Config.Env.includes('OLDX_H2AH_ENABLED=false'),'CANDIDATE_IMAGE_ID_OR_CONFIG');
    receipt.image=image;receipt.digestMeaning='LOCAL_DOCKER_ID_ONLY; NOT_PUBLISHED_OCI_CHILD_OR_CONFIG_PROOF';
    id=(await command(['run','--detach','--pull=never','--name',name,'--label','oldx.repair.attempt='+attempt,'--label','oldx.repair.role='+role,
     '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','128','--memory','768m','--memory-swap','768m','--cpus','1',
     '--user','65532:65532','-e','OLDX_H2AH_ENABLED=false',image],role+'-START',{timeout:30000})).trim();
    must(/^[a-f0-9]{64}$/.test(id),'CONTAINER_ID_UNKNOWN');
    const state=verifyContainer(JSON.parse(await command(['inspect',id],role+'-INITIAL_STATE'))[0],{id,image,attempt,role});owned=true;
    receipt.main={running:state.State.Running,exit:state.State.ExitCode,oom:state.State.OOMKilled};must(state.State.Running===true,'MAIN_EXIT_BEFORE_PROBE');
    const probe=JSON.parse(await command(['exec',id,'/nodejs/bin/node','--input-type=module','-e',PROBE,role],role+'-OFF_PROBE',{timeout:18000}));
    verifyOffProbe(probe,role);receipt.probe=probe;receipt.startup='PASS';
   }catch(e){receipt.primaryFailure=e.code??'LOCAL_CANDIDATE_UNKNOWN';receipt.startup='FAILED';
    if(!e.code||/UNKNOWN|TIMEOUT|OUTPUT_OVERFLOW|OWNERSHIP|ISOLATION|CANDIDATE_IMAGE_ID_OR_CONFIG/.test(receipt.primaryFailure))unknown=true;}
   finally{
    // Primary failure is durable BEFORE diagnostics, stop and removal.
    await save();
    if(id&&image){
     try{
      const state=verifyContainer(JSON.parse(await command(['inspect',id],role+'-FINAL_STATE'))[0],{id,image,attempt,role});owned=true;
      receipt.main={running:state.State.Running,exit:state.State.ExitCode,oom:state.State.OOMKilled};
      if(state.State.OOMKilled!==false)receipt.primaryFailure??='OOM_TRUE_OR_UNKNOWN';
      await command(['logs','--tail','100',id],role+'-LOGS',{limit:131072});
      if(state.State.Running){await command(['stop','--time','6',id],role+'-SIGTERM',{timeout:15000});stopped=true;}
      const after=verifyContainer(JSON.parse(await command(['inspect',id],role+'-STOP_STATE'))[0],{id,image,attempt,role});
      if(after.State.Running!==false||after.State.OOMKilled!==false||after.State.ExitCode!==0)receipt.primaryFailure??='MAIN_EXIT_OR_SIGTERM_FAILED';
      receipt.shutdown={stopped,exit:after.State.ExitCode,oom:after.State.OOMKilled};
      must(after.State.Running===false,'STOP_NOT_CONFIRMED');
      // Remove only this exact stopped ID after ownership and evidence persistence.
      await save();must((await command(['rm',id],role+'-REMOVE')).trim()===id,'REMOVE_ACK_UNKNOWN');receipt.cleanup='REMOVED';
     }catch(e){unknown=true;receipt.cleanup='UNKNOWN';receipt.cleanupFailure=e.code??'CLEANUP_UNKNOWN';}
    }else if(id||receipt.image!=='NOT_BUILT'&&receipt.primaryFailure?.startsWith(role+'-START')){unknown=true;receipt.cleanup='UNKNOWN';}
    Object.assign(receipt,primaryWithCleanup(receipt.primaryFailure,receipt.cleanup==='NOT_CREATED'?'REMOVED':receipt.cleanup));
    if(!id&&receipt.cleanup==='REMOVED')receipt.cleanup='NOT_CREATED';
    await save();
   }
   must(!unknown,'CLEANUP_OR_OWNERSHIP_UNKNOWN_STOP_ALL');
   must(!receipt.primaryFailure,'A2_ROLE_FAILED_STOP_REMAINING_BUILDS');
   // Never spend three more builds after a failed common import gate; no retry.
  }
  for(const [name,expected]of Object.entries(protectedHashes))must(sha(await readFile(HISTORIC_DIR+'/'+name))===expected,'HISTORIC_EVIDENCE_CHANGED');
  summary.outcome=ROLES.every(role=>summary.roles[role]?.primaryFailure===null)?'ALL_LOCAL_OFF_CANDIDATES_PASS_SECURITY_HOLD':'CONSOLIDATED_FAILURES_NO_RETRY';
 }catch(e){summary.outcome='STOP_NO_RETRY';summary.failure=e.code??'UNKNOWN';}
 finally{await save();}
 console.log(JSON.stringify({outcome:summary.outcome,roles:summary.roles,summarySha256:sha(await readFile(evidence+'/summary.json')),security:'HOLD',production:'OFF'}));
 process.exitCode=summary.outcome==='ALL_LOCAL_OFF_CANDIDATES_PASS_SECURITY_HOLD'?0:1;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{if(process.argv.slice(2).join()==='--inspect-existing-stage-a-read-only')console.log(JSON.stringify(withReportHash(await inspectStageA())));else await main(process.argv.slice(2));}catch(e){console.log(JSON.stringify({outcome:'STOP',code:e.code??'SOURCE_OR_PREFLIGHT_UNKNOWN',execution:'NOT_ASSERTED_CHECK_PRESERVED_MARKER'}));process.exitCode=1;}
}
