// DEFAULT OFF. Source-only preparation is NOT owner consent for any live operation.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {A2D_SCOPE} from './step05-stage-a2d-bases.mjs';
export function parseA2DApproval(args){
 must(args.length===6&&args[0]==='--execute-a2d-once'&&args[1]==='--approve-at-most-two-exact-public-base-pulls'&&
  args[2]==='--approve-two-base-probes-and-four-source-checks'&&args[3]==='--approve-anonymous-locked-npm-and-mediator-first-builds'&&
  args[4]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[5]),'A2D_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');return args[5];
}
export async function main(args){return runApprovedWorkflow(parseA2DApproval(args),'A2D');}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){try{await main(process.argv.slice(2));}catch(error){console.log(JSON.stringify({scope:A2D_SCOPE,status:'STOP',code:safeCode(error),execution:'NOT_ASSERTED_CHECK_PRESERVED_A2D_MARKER',production:'OFF',security:'HOLD'}));process.exitCode=1;}}
