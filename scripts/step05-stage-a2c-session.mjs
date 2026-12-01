import {mkdir,writeFile,rename,open,lstat,realpath} from 'node:fs/promises';import {resolve} from 'node:path';
import {ROLES,entrypoint} from './step05-four-role-package-policy.mjs';
import {A2G_SCOPE} from './step05-stage-a2g-control.mjs';
import {A2H_SCOPE} from './step05-stage-a2h-control.mjs';
import {A2I_SCOPE} from './step05-stage-a2i-control.mjs';
import {A2J_SCOPE} from './step05-stage-a2j-control.mjs';
import {must,commandFailure,verifyContainer,verifySessionPolicy,confirmedContainerAbsent,verifyOffProbe,PROBE} from './step05-four-role-candidate-support.mjs';
import {claimOnce,SCOPE,validateNodeProbe,syncDirectory,OLD_PINS} from './step05-stage-a2c-preflight.mjs';
import {classifyPlainFailure,acceptGateReport,safeCode} from './step05-stage-a2c-evidence.mjs';
import {nodePolicy} from './step05-four-role-image-import-check.mjs';
import {validateProcessCompletion,strictJSONObject} from './step05-stage-a2c-subprocess-contract.mjs';
import {verifyBuilderContainer} from './step05-builder-container-identity.mjs';
import {containerLookup} from './step05-pinned-base-reference.mjs';
export async function verifySourceRoot(path){const s=await lstat(path);must(s.isDirectory()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o222)&&(s.mode&0o555)===0o555&&await realpath(path)===resolve(path),'A2C_SOURCE_ROOT_OWNER_OR_MODE');return path;}
export class A2CSession{
 constructor({directory,attempt,revision,command,save,clock=()=>performance.now(),budgetMs=100*60*1000,profile='A2C'}={}){must(['A2C','A2D','A2E','A2F','A2G','A2H','A2I','A2J'].includes(profile),'A2C_SESSION_PROFILE');this.profile=profile;this.scope=profile==='A2J'?A2J_SCOPE:profile==='A2I'?A2I_SCOPE:profile==='A2H'?A2H_SCOPE:profile==='A2G'?A2G_SCOPE:profile==='A2F'?'oldx.stage-a2f.cached-bases.mediator-first.v1':profile==='A2E'?'oldx.stage-a2e.builder-only.mediator-first.v1':profile==='A2D'?'oldx.stage-a2d.pinned-bases.mediator-first.v1':SCOPE;this.prefix='oldx-'+profile.toLowerCase();this.directory=directory;this.attempt=attempt;this.revision=revision;this.transport=command;this.persist=save;this.sequence=0;this.clock=clock;this.started=clock();this.budgetMs=budgetMs;this.matrix=Object.fromEntries(ROLES.map(r=>[r,{status:'NOT_ATTEMPTED',imageId:null,runtime:{status:'NOT_RUN',cleanup:'NOT_CREATED'}}]));}
 budget(){const remaining=this.budgetMs-(this.clock()-this.started);must(remaining>0,'A2C_TOTAL_TIME_BUDGET');return remaining;}
 authorizeCandidates({sourceRevision,contexts,bases,sourceChecks,storage,dependencies,proofs}){
  this.preflightAuthorized=false;this.permitContexts=null;
  must(sourceRevision===this.revision&&proofs?.proofCount===4&&proofs.historicalOnly===true&&proofs.parentSha256==='909c7006e83f37a2ceca009f6d673de829c4a5673b356a914e2801b846f0f9e1','A2C_PREFLIGHT_SOURCE_OR_PROOFS');
  must(storage?.backingDrive==='D'&&storage.physicalFreeBytes>=24*1024**3,'A2C_PREFLIGHT_STORAGE');
  for(const name of ['runtime','builder']){const base=bases?.[name];must(/^sha256:[a-f0-9]{64}$/.test(base?.id??''),'A2C_PREFLIGHT_BASE_ID');validateNodeProbe({schema:'oldx.a2c.node.v1',node:[base.node.major,base.node.minor,base.node.patch].join('.'),uid:65532,gid:65532});}
  for(const role of ROLES){const c=contexts?.[role],r=sourceChecks?.[role];
   must(/^[a-f0-9]{64}$/.test(c?.provenanceSha256??'')&&r?.kind==='source'&&r.status==='PASS'&&r.primaryFailure===null&&r.cleanup==='REMOVED'&&r.shutdown?.exit===0&&r.shutdown.oom===false,'A2C_PREFLIGHT_ROLE_INCOMPLETE');
   acceptGateReport(JSON.stringify({schema:'oldx.image-import-gate.v2',...r.result,passed:true,code:'PASS',stage:'COMPLETE',failures:[],dependencyFailures:[]}),role,c.files,bases.runtime.node);
  }
  for(const role of ['mediator','backend'])must(dependencies?.[role]?.exitCode===0&&dependencies[role].timedOut===false&&dependencies[role].overflow===false,'A2C_PREFLIGHT_DEPENDENCIES');
  must(Array.isArray(proofs.reservedIds)&&proofs.reservedIds.length>=8&&proofs.reservedIds.every(x=>/^sha256:[a-f0-9]{64}$/.test(x))&&Object.values(OLD_PINS).every(x=>proofs.reservedIds.includes('sha256:'+x)),'A2C_PREFLIGHT_OLD_IMAGE_IDENTITIES');
  this.reservedIds=new Set([...proofs.reservedIds,bases.runtime.id,bases.builder.id]);
  this.permitContexts=contexts;this.preflightAuthorized=true;
 }
 async call(args,stage,options={}){
  must(Array.isArray(args)&&['context','info','image','create','start','inspect','exec','wait','logs','stop','rm','build'].includes(args[0])&&
   (args[0]!=='context'||args[1]==='inspect')&&(args[0]!=='image'||args[1]==='inspect'),'A2C_DOCKER_OPERATION_NOT_ALLOWED');
  if(!/(?:-INSPECT|-LOGS|-SIGTERM|-REMOVE)$/.test(stage))options={...options,timeout:Math.min(options.timeout??30000,this.budget())};
  const result=await this.transport(args,options);await this.persist('command-'+String(++this.sequence).padStart(4,'0')+'-'+stage,{stage,...result},true);return result;
 }
 async need(args,stage,options={}){const result=await this.call(args,stage,options);must(!commandFailure(result,stage),'A2C_'+(commandFailure(result,stage)??'COMMAND').toUpperCase().replaceAll('-','_'));return result.stdout;}
 async inspect(name,key,expected){
  const r=await this.call(['inspect',name],key+'-INSPECT');
  if(confirmedContainerAbsent(r,name))return null;
  must(!commandFailure(r,key+'-INSPECT'),'A2C_CONTAINER_INSPECT_UNKNOWN');
  const rows=JSON.parse(r.stdout);strictJSONObject('{"rows":'+r.stdout+'}');must(Array.isArray(rows)&&rows.length===1,'A2C_CONTAINER_STATE_SCHEMA');const s=rows[0];
  must(new RegExp('^/?'+this.prefix+'-[a-z0-9-]+$').test(s.Name??'')&&s.Name.replace(/^\//,'')===name&&/^[a-f0-9]{64}$/.test(s.Id??''),'A2C_CONTAINER_IDENTITY');
  if(expected.id)must(s.Id===expected.id,'A2C_CONTAINER_ID_DRIFT');
  if(expected.mount&&(this.profile==='A2F'||this.profile==='A2G'||this.profile==='A2H'||this.profile==='A2I'||this.profile==='A2J')){await verifySourceRoot(expected.mount);must(s.Config?.WorkingDir==='/app','A2C_SOURCE_WORKDIR_DRIFT');}
  const ownership={id:expected.id??s.Id,image:expected.image,attempt:this.attempt,role:expected.role,mount:expected.mount};
  if(this.profile==='A2I'&&expected.role==='base-builder'){
   verifyBuilderContainer(s,{...ownership,id:expected.id,dockerLookupRef:expected.dockerLookupRef},expected.builderProof);
  }else verifyContainer(s,ownership);
  verifySessionPolicy(s,{scope:this.scope,source:this.revision,nodePath:expected.nodePath,args:expected.args});
  return s;
 }
 async container({key,image,dockerLookupRef,role,nodePath,args=[],mount,kind,node,files,builderProof}){
  must(/^[a-z0-9-]+$/.test(key)&&/^sha256:[a-f0-9]{64}$/.test(image),'A2C_CONTAINER_SCOPE');
  const lookup=containerLookup({expectedImageId:image,dockerLookupRef,kind,role});
  await claimOnce(this.directory+'/'+key+'-runtime.marker',{scope:this.scope,attempt:this.attempt});
  const name=this.prefix+'-'+key+'-'+this.attempt,receipt={kind,status:'ATTEMPTED',primaryFailure:null,cleanup:'NOT_CREATED'},expected={image,role,nodePath,args,mount,dockerLookupRef,builderProof};
  let state=null,id,created=false,logs=null,startFailed=false,startEvidencePending=false;
  const save=()=>this.persist(key+'-runtime',receipt);
  try{
   if(mount&&(this.profile==='A2F'||this.profile==='A2G'||this.profile==='A2H'||this.profile==='A2I'||this.profile==='A2J'))await verifySourceRoot(mount);
   const options=['create','--pull=never',...(dockerLookupRef?['--platform','linux/amd64']:[]),'--name',name,'--label','oldx.repair.attempt='+this.attempt,'--label','oldx.repair.role='+role,
    '--label','oldx.a2c.scope='+this.scope,'--label','oldx.a2c.source='+this.revision,'--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
    '--pids-limit','128','--memory','768m','--memory-swap','768m','--cpus','1','--restart=no','--log-driver=local','--log-opt','max-size=1m','--log-opt','max-file=1','--log-opt','compress=false',
    '--user','65532:65532','-e','OLDX_H2AH_ENABLED=false'];
   if(mount)options.push('--volume',mount+':/app:ro');
   if(nodePath)options.push('--entrypoint',nodePath);
   if(mount)options.push('--workdir','/app');
   options.push(lookup,...args);created=true;
   id=(await this.need(options,key+'-CREATE')).trim();must(/^[a-f0-9]{64}$/.test(id),'A2C_CREATE_ID_UNKNOWN');expected.id=id;
   state=await this.inspect(name,key,expected);must(state!==null,'A2C_CREATED_CONTAINER_MISSING');
   receipt.containerId=id;receipt.imageId=image;if(dockerLookupRef)receipt.dockerLookupRef=dockerLookupRef;
   const startStage=key+'-START';
   startEvidencePending=true;
   const start=await this.call(['start',id],startStage);
   startEvidencePending=false;
   const startFailure=commandFailure(start,startStage);
   if(startFailure){
    startFailed=true;
    must(false,'A2C_'+startFailure.toUpperCase().replaceAll('-','_'));
   }
   if(kind==='runtime'){
    state=await this.inspect(name,key,expected);must(state?.State?.Running===true,'A2C_MAIN_EXIT_BEFORE_PROBE');
    const response=await this.call(['exec',id,'/nodejs/bin/node','--input-type=module','-e',PROBE,role],key+'-OFF-PROBE',{timeout:18000});
    receipt.probeProcess={exitCode:response.code,timedOut:response.timedOut,overflow:response.overflow};
    must(!commandFailure(response,key+'-OFF-PROBE'),'A2C_'+(commandFailure(response,key+'-OFF-PROBE')??'PROBE').toUpperCase().replaceAll('-','_'));
    const probe=strictJSONObject(response.stdout);verifyOffProbe(probe,role);receipt.probe=probe;
   }else{
    const exit=(await this.need(['wait',id],key+'-WAIT',{timeout:45000})).trim();
    logs=await this.call(['logs','--tail','1000',id],key+'-LOGS',{limit:1048576});must(!commandFailure(logs,key+'-LOGS'),'A2C_PREFLIGHT_LOGS_UNKNOWN');
    state=await this.inspect(name,key,expected);must(exit==='0'&&state?.State?.ExitCode===0&&state.State.OOMKilled===false,'A2C_PREFLIGHT_PROCESS_FAILED');
    receipt.subprocessDiagnostic=validateProcessCompletion(logs,{limit:1048576});
    if(kind==='node'){const observed=strictJSONObject(logs.stdout);receipt.nodeObserved=nodePolicy(observed.node).node;receipt.result=validateNodeProbe(observed);}
    else receipt.result=acceptGateReport(logs.stdout,role,files,node);
   }
  }catch(error){receipt.primaryFailure=safeCode(error);receipt.status='FAILED';}
  // Primary evidence must be durable before diagnostics, stop or removal.
  try{await save();}catch{return {...receipt,status:'FAILED',primaryFailure:receipt.primaryFailure??'A2C_EVIDENCE_PERSIST_FAILED',cleanup:'UNKNOWN'};}
  if(startEvidencePending){receipt.cleanup='UNKNOWN';await save();return receipt;}
  if(created)try{
   state=await this.inspect(name,key,expected);
   if(!state){receipt.cleanup='CONFIRMED_ABSENT';receipt.primaryFailure??='A2C_CONTAINER_DISAPPEARED';}
   else{
    must(expected.id===state.Id,'A2C_CLEANUP_CREATE_ID_UNVERIFIED');
    receipt.containerId=id;receipt.imageId=image;receipt.main={running:state.State.Running,exit:state.State.ExitCode,oom:state.State.OOMKilled};
    try{
     logs??=await this.call(['logs','--tail','1000',id],key+'-LOGS',{limit:1048576});
     must(!commandFailure(logs,key+'-LOGS'),'A2C_DIAGNOSTIC_LOGS_INCOMPLETE');
     validateProcessCompletion(logs,{limit:1048576});
     if(receipt.primaryFailure)receipt.failureEvidence={...classifyPlainFailure({...logs,code:state.State.ExitCode},ROLES.includes(role)?role:'mediator'),phase:kind};
    }catch(error){
     receipt.diagnosticFailure=safeCode(error);
     if(!startFailed)throw error;
    }
    if(state.State.OOMKilled!==false)receipt.primaryFailure??='A2C_OOM_TRUE_OR_UNKNOWN';
    await save();
    if(!startFailed&&state.State.Running===true)await this.need(['stop','--time','6',id],key+'-SIGTERM',{timeout:15000});
    state=await this.inspect(name,key,expected);const stopped=state?.State;
    must(stopped?.Running===false&&stopped.Paused===false&&stopped.Restarting===false&&stopped.Dead===false&&
     stopped.OOMKilled===false&&Number.isInteger(stopped.ExitCode)&&['created','exited'].includes(stopped.Status),'A2C_STOP_NOT_CONFIRMED');
    receipt.shutdown={exit:state.State.ExitCode,oom:state.State.OOMKilled};
    if(state.State.ExitCode!==0||state.State.OOMKilled!==false)receipt.primaryFailure??='A2C_MAIN_EXIT_OR_SIGTERM_FAILED';
    await save();
    const removed=await this.call(['rm',id],key+'-REMOVE');
    validateProcessCompletion(removed,{limit:1048576});
    must(removed.stdout.trim()===id,'A2C_REMOVE_ACK_UNKNOWN');
    const absent=await this.call(['inspect',id],key+'-ABSENT-INSPECT');must(confirmedContainerAbsent(absent,id),'A2C_REMOVAL_ABSENCE_UNVERIFIED');receipt.cleanup='REMOVED';
   }
  }catch(error){receipt.cleanup='UNKNOWN';receipt.cleanupFailure=safeCode(error);receipt.primaryFailure??='A2C_CLEANUP_UNKNOWN';}
  receipt.status=receipt.primaryFailure===null&&receipt.cleanup==='REMOVED'?'PASS':'FAILED';await save();return receipt;
 }
 async buildAndRuntime(role,context){
  must(ROLES.includes(role)&&this.activeBuildRole===role&&this.preflightAuthorized===true&&this.permitContexts[role]===context,'A2C_BUILD_NOT_AUTHORIZED');
  must(this.budget()>=1260000,'A2C_INSUFFICIENT_REMAINING_BUILD_BUDGET');
  await claimOnce(this.directory+'/'+role+'-build.marker',{scope:this.scope,attempt:this.attempt});
  const tag=this.prefix+'-'+role+':'+this.attempt;
  const result=await this.call(['build','--progress=plain','--pull=false','--platform','linux/amd64','--label','oldx.repair.attempt='+this.attempt,
   '--label','oldx.repair.role='+role,'--label','oldx.a2c.scope='+this.scope,'--label','oldx.a2c.source='+this.revision,
   '-f','deployment/four-role/Dockerfile.'+role,'-t',tag,'.'],role+'-BUILD',{cwd:context.context,timeout:1200000,limit:8*1024*1024});
  const receipt={status:'FAILED',imageId:null,runtime:{status:'NOT_RUN',cleanup:'NOT_CREATED'},buildExit:result.code,provenanceSha256:context.provenanceSha256};this.matrix[role]=receipt;
  if(commandFailure(result,'BUILD')){receipt.failure=classifyPlainFailure(result,role);await this.persist(role+'-result',receipt);return receipt;}
  const rows=JSON.parse(await this.need(['image','inspect',tag],role+'-IMAGE'));
  must(rows.length===1,'A2C_IMAGE_SCHEMA');const image=rows[0],c=image.Config;
  must(!this.reservedIds?.has(image.Id),'A2C_DERIVED_EQUALS_BASE_OR_HISTORIC');
  must(/^sha256:[a-f0-9]{64}$/.test(image.Id??'')&&image.Os==='linux'&&image.Architecture==='amd64'&&c?.User==='65532:65532'&&c.WorkingDir==='/app'&&
   JSON.stringify(c.Entrypoint)===JSON.stringify(['/nodejs/bin/node'])&&JSON.stringify(c.Cmd)===JSON.stringify([entrypoint(role)])&&c.StopSignal==='SIGTERM'&&!c.Volumes&&!c.Healthcheck&&
   c.Env?.includes('OLDX_H2AH_ENABLED=false')&&!c.Env.some(e=>/^OLDX_.*=true$/.test(e))&&c.Labels?.['oldx.repair.attempt']===this.attempt&&c.Labels['oldx.repair.role']===role&&c.Labels['oldx.a2c.source']===this.revision,'A2C_DERIVED_IMAGE_ID_OR_CONFIG');
  receipt.imageId=image.Id;receipt.configVerified=true;receipt.identityMeaning='LOCAL_DOCKER_ID_NOT_PUBLISHED_OCI_PROOF';
  receipt.runtime=await this.container({key:role,image:image.Id,role,kind:'runtime'});
  receipt.status=receipt.runtime.status==='PASS'&&receipt.runtime.cleanup==='REMOVED'?'PASS':'FAILED';await this.persist(role+'-result',receipt);return receipt;
 }
 async candidates(contexts){
  must(this.preflightAuthorized===true&&contexts===this.permitContexts&&typeof this.beforeBuild==='function','A2C_ALL_PREFLIGHT_REQUIRED_BEFORE_BUILD');
  must(!this.candidatesConsumed,'A2C_CANDIDATE_PHASE_ALREADY_CONSUMED');this.candidatesConsumed=true;
  // Same workflow, sequential: no remaining build claim exists until Mediator fully passes.
  for(const role of ROLES){await this.beforeBuild?.(role);this.activeBuildRole=role;let result;
   try{result=await this.buildAndRuntime(role,contexts[role]);}finally{this.activeBuildRole=null;}
   const r=result.runtime;must(result.status==='PASS'&&result.buildExit===0&&result.configVerified===true&&/^sha256:[a-f0-9]{64}$/.test(result.imageId??'')&&
    r?.kind==='runtime'&&r.status==='PASS'&&r.primaryFailure===null&&r.cleanup==='REMOVED'&&r.shutdown?.exit===0&&r.shutdown.oom===false&&r.main?.oom===false,'A2C_'+role.toUpperCase()+'_STOP_NO_LATER_BUILDS');
   verifyOffProbe(r.probe,role);
  }
  return this.matrix;
 }
}
export async function privateStore(directory){
 await mkdir(directory,{mode:0o700});let sequence=0;
 return async(name,value,exclusive=false)=>{
  must(/^[a-zA-Z0-9-]+$/.test(name),'A2C_EVIDENCE_NAME');const target=directory+'/'+name+'.json',temp=directory+'/.write-'+(++sequence);
  const file=await open(temp,'wx',0o600);try{await file.writeFile(JSON.stringify(value,null,2)+'\n');await file.sync();}finally{await file.close();}
  if(exclusive){await claimOnce(target,value);await (await import('node:fs/promises')).unlink(temp);}else await rename(temp,target);
  await syncDirectory(directory);
 };
}
