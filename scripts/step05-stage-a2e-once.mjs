// DEFAULT OFF. Requires NEW explicit A2E owner approval; never reruns A2C/A2D main.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';import {A2E_SCOPE} from './step05-stage-a2e-bases.mjs';
export function parseA2EApproval(args){must(args.length===6&&args[0]==='--execute-a2e-once'&&args[1]==='--approve-one-exact-builder-pull-and-runtime-reuse'&&args[2]==='--approve-two-base-probes-and-four-source-checks'&&args[3]==='--approve-anonymous-locked-npm-and-mediator-first-builds'&&args[4]==='--approved-source-sha'&&/^[a-f0-9]{40}$/.test(args[5]),'A2E_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');return args[5];}
export async function main(args){return runApprovedWorkflow(parseA2EApproval(args),'A2E');}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){try{await main(process.argv.slice(2));}catch(error){console.log(JSON.stringify({scope:A2E_SCOPE,status:'STOP',code:safeCode(error),execution:'NOT_ASSERTED_CHECK_PRESERVED_A2E_MARKER',production:'OFF',security:'HOLD'}));process.exitCode=1;}}
