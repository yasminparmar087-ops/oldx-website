// Default OFF. The evidence review mode only reads historical files.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';
import {A2H_SCOPE, readA2GEvidence} from './step05-stage-a2h-control.mjs';

export function parseA2HApproval(args) {
 must(args.length === 7 && args[0] === '--execute-a2h-once' &&
  args[1] === '--approve-two-base-probes-and-four-source-checks' &&
  args[2] === '--approve-locked-npm-and-mediator-first-builds' &&
  args[3] === '--approved-source-sha' && /^[a-f0-9]{40}$/.test(args[4]) &&
  args[5] === '--approved-a2g-evidence-sha256' && /^[a-f0-9]{64}$/.test(args[6]),
 'A2H_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');
 return {approved: args[4], evidenceSha256: args[6]};
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
 try {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--review-a2g-evidence') {
   const {digest} = await readA2GEvidence();
   console.log(JSON.stringify({scope: A2H_SCOPE, status: 'SAVED_EVIDENCE_VERIFIED',
    evidenceSha256: digest, production: 'OFF', security: 'HOLD'}));
  } else {
   const {approved, evidenceSha256} = parseA2HApproval(args);
   await runApprovedWorkflow(approved, 'A2H', {evidenceSha256});
  }
 } catch (error) {
  console.log(JSON.stringify({scope: A2H_SCOPE, status: 'STOP', code: safeCode(error),
   production: 'OFF', security: 'HOLD'}));
  process.exitCode = 1;
 }
}
