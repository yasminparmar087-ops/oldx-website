// Default OFF. Only the complete A2G approval can dispatch the shared pipeline.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';
import {A2G_SCOPE} from './step05-stage-a2g-control.mjs';

export function parseA2GApproval(args) {
 must(args.length === 5 && args[0] === '--execute-a2g-once' &&
  args[1] === '--approve-two-base-probes-and-four-source-checks' &&
  args[2] === '--approve-locked-npm-and-mediator-first-builds' &&
  args[3] === '--approved-source-sha' && /^[a-f0-9]{40}$/.test(args[4]),
 'A2G_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');
 return args[4];
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
 try {
  await runApprovedWorkflow(parseA2GApproval(process.argv.slice(2)), 'A2G');
 } catch (error) {
  console.log(JSON.stringify({scope: A2G_SCOPE, status: 'STOP', code: safeCode(error),
   production: 'OFF', security: 'HOLD'}));
  process.exitCode = 1;
 }
}
