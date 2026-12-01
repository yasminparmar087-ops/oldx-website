// Default OFF. Review mode only reads the retained A2I evidence.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {must} from './step05-four-role-candidate-support.mjs';
import {safeCode} from './step05-stage-a2c-evidence.mjs';
import {runApprovedWorkflow} from './step05-stage-a2c-once.mjs';
import {A2J_SCOPE, readA2IEvidence} from './step05-stage-a2j-control.mjs';

export function parseA2JApproval(args) {
 must(args.length === 7 && args[0] === '--execute-a2j-once' &&
  args[1] === '--approve-reverified-bases-and-four-fresh-source-checks' &&
  args[2] === '--approve-locked-npm-and-mediator-first-builds' &&
  args[3] === '--approved-source-sha' && /^[a-f0-9]{40}$/.test(args[4]) &&
  args[5] === '--approved-a2i-evidence-sha256' && /^[a-f0-9]{64}$/.test(args[6]),
 'A2J_DEFAULT_OFF_NEW_OWNER_APPROVAL_REQUIRED');
 return {approved: args[4], evidenceSha256: args[6]};
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
 try {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--review-a2i-evidence') {
   const {digest, summarySha256} = await readA2IEvidence();
   console.log(JSON.stringify({scope: A2J_SCOPE, status: 'SAVED_A2I_EVIDENCE_VERIFIED',
    evidenceSha256: digest, summarySha256, production: 'OFF', security: 'HOLD'}));
  } else {
   const {approved, evidenceSha256} = parseA2JApproval(args);
   await runApprovedWorkflow(approved, 'A2J', {evidenceSha256});
  }
 } catch (error) {
  console.log(JSON.stringify({scope: A2J_SCOPE, status: 'STOP', code: safeCode(error), production: 'OFF', security: 'HOLD'}));
  process.exitCode = 1;
 }
}
