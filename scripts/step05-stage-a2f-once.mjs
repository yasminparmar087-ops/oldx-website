// Default OFF; read-only preflight is a separate mode and NEVER dispatches execution.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';import {A2F_SCOPE,preflightA2F} from './step05-stage-a2f-control.mjs';
export function parseA2FArgs(args){
 if(args.length===3&&args[0]==='--preflight-read-only'&&args[1]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[2]))return {mode:'READ_ONLY',approved:args[2]};
 must(args.length===5&&args[0]==='--execute-a2f-once'&&args[1]==='--approve-two-base-probes-and-four-source-checks'&&args[2]==='--approve-locked-npm-and-mediator-first-builds'&&args[3]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[4]),'A2F_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');return {mode:'EXECUTE',approved:args[4]};
}
export async function main(args){const parsed=parseA2FArgs(args);if(parsed.mode==='READ_ONLY'){const p=await preflightA2F({approved:parsed.approved});console.log(JSON.stringify(p.report));process.exitCode=p.ready?0:1;return;}return runApprovedWorkflow(parsed.approved,'A2F');}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){try{await main(process.argv.slice(2));}catch(error){console.log(JSON.stringify({scope:A2F_SCOPE,status:'STOP',code:safeCode(error),production:'OFF',security:'HOLD'}));process.exitCode=1;}}
