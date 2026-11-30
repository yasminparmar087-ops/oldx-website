// NO stop/force/volume deletion. Separate express owner consent for ONE exact stopped ID.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
import {must,boundedCommand} from './step05-four-role-candidate-support.mjs';import {privateStore} from './step05-stage-a2c-session.mjs';import {hashFile,sha,requireAbsentMarker,preserveSnapshots} from './step05-stage-a2c-preflight.mjs';
import {readFile} from 'node:fs/promises';import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {CLEANUP_SCOPE,CLEANUP_TARGET,CLEANUP_PLAN_SHA256,CLEANUP_MARKER,CLEANUP_DIRECTORY,sourceIdentity,readA2FHistory,readOnlyDocker,localDaemon,cleanupStoppedTarget} from './step05-stage-a2f-control.mjs';
export function parseCleanupArgs(args){must(args.length===8&&args[0]==='--execute-exact-stopped-cleanup-once'&&args[1]==='--confirm-owner-exact-stopped-id'&&args[2]==='--container-id'&&args[3]===CLEANUP_TARGET.containerId&&args[4]==='--plan-sha256'&&args[5]===CLEANUP_PLAN_SHA256&&args[6]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[7]),'A2F_CLEANUP_DEFAULT_OFF_EXACT_APPROVAL_REQUIRED');return args[7];}
export async function main(args){const approved=parseCleanupArgs(args);await requireAbsentMarker(CLEANUP_MARKER);const source=await sourceIdentity(approved),history=await readA2FHistory();
 const read=readOnlyDocker(source.docker,history.dockerEnv);await localDaemon(read);await preserveSnapshots(history.snapshots);
 const save=await privateStore(CLEANUP_DIRECTORY),command=async a=>{must(JSON.stringify(a)===JSON.stringify(['container','inspect',CLEANUP_TARGET.containerId])||JSON.stringify(a)===JSON.stringify(['container','rm',CLEANUP_TARGET.containerId]),'A2F_CLEANUP_COMMAND_DENIED');return boundedCommand(source.docker.path,a,{env:history.dockerEnv,timeout:30000,limit:1048576});};
 const result=await cleanupStoppedTarget({command,save,approved,sourceRevision:source.revision,checkSource:source.checkSource,checkDocker:async()=>{await preserveSnapshots(history.snapshots);must(await hashFile(source.docker.path)===source.docker.sha256,'A2F_DOCKER_BINARY_DRIFT');}});
 console.log(JSON.stringify({...result,receiptSha256:sha(await readFile(CLEANUP_DIRECTORY+'/summary.json'))}));process.exitCode=result.status==='REMOVED_ABSENCE_CONFIRMED'?0:1;
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){try{await main(process.argv.slice(2));}catch(error){console.log(JSON.stringify({scope:CLEANUP_SCOPE,status:'STOP',code:safeCode(error),production:'OFF',security:'HOLD'}));process.exitCode=1;}}
