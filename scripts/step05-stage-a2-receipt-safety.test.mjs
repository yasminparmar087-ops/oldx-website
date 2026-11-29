import test from 'node:test';import assert from 'node:assert/strict';import {execFile} from 'node:child_process';import {promisify} from 'node:util';
import {classifyBuildReceipt,withReportHash,parseReceiptJSON} from './step05-stage-a-build-receipts.mjs';import {ROLES} from './step05-four-role-package-policy.mjs';
import {A2_EXECUTION_RELEASED} from './step05-four-role-stage-a2-once.mjs';
const receipt=report=>({code:1,timedOut:false,overflow:false,stdout:'',stderr:'#12 0.123 '+JSON.stringify(report)});
for(const role of ROLES)test(role+': extracts structured codes/version only, never paths or exception values',()=>{
 const raw={role,node:'24.22.3',passed:false,failures:[{category:'ERR_MODULE_NOT_FOUND',specifier:'/root/SECRET_PRIVATE_PATH'}],dependencyFailures:[{code:'PACKAGE_EXPORT_TARGET_MISSING',target:'SECRET_TEST_TOKEN'}]};
 const value=classifyBuildReceipt(receipt(raw),role);assert.equal(value.classification,'STRUCTURED_GATE_FAILURE');assert.deepEqual(value.node,{major:24,minor:22,patch:3});assert.equal(JSON.stringify(value).includes('SECRET'),false);
});
test('old catch is classified explicitly as exact reason lost, never Node-version proof',()=>{
 const value=classifyBuildReceipt(receipt({passed:false,category:'IMAGE_IMPORT_CHECK_INVALID'}),'reader');assert.equal(value.classification,'EXACT_REASON_LOST_BY_OLD_CATCH');assert.equal(value.node,null);
});
test('generic BuildKit keywords alone cannot establish an import-gate failure cause',()=>{
 const value=classifyBuildReceipt({code:1,timedOut:false,overflow:false,stdout:'',stderr:'BUILD_IMPORT_GATE failed to solve did not complete successfully'},'gateway');assert.equal(value.classification,'STRUCTURED_GATE_REPORT_NOT_RETAINED');
});
test('safe evidence checksum binds the complete redacted four-role report',()=>{const report={readOnly:true,matrix:ROLES.map(role=>classifyBuildReceipt(receipt({passed:false,category:'IMAGE_IMPORT_CHECK_INVALID'}),role))};assert.match(withReportHash(report).reportSha256,/^[a-f0-9]{64}$/);assert.notEqual(withReportHash(report).reportSha256,withReportHash({...report,readOnly:false}).reportSha256);});
test('unknown error categories redact every supplied string',()=>{
 const value=classifyBuildReceipt(receipt({role:'reader',passed:false,failures:[{category:'SECRET_TOKEN'}],dependencyFailures:[]}),'reader');assert.deepEqual(value.codes,['REDACTED_UNKNOWN']);assert.equal(JSON.stringify(value).includes('SECRET_TOKEN'),false);
});
test('distinct structured reports and wrong-role evidence fail closed',()=>{
 const a=receipt({role:'reader',passed:false,failures:[{category:'ERR_MODULE_NOT_FOUND'}],dependencyFailures:[]});
 a.stdout=JSON.stringify({role:'reader',passed:false,failures:[{category:'MODULE_NOT_FOUND'}],dependencyFailures:[]});assert.throws(()=>classifyBuildReceipt(a,'reader'),/MULTIPLE/);
 assert.throws(()=>classifyBuildReceipt(receipt({role:'backend',passed:false,failures:[],dependencyFailures:[]}),'reader'),/ROLE/);
});
test('timeouts, overflow, non-1 exit and oversized evidence are never interpreted as old exact failure',()=>{
 for(const patch of [{timedOut:true},{overflow:true},{code:0},{code:137},{stderr:'x'.repeat(2*1024*1024+1)}])assert.throws(()=>classifyBuildReceipt({...receipt({}),...patch},'reader'));
});
test('safe causal stop code survives classifier errors without any message contents',()=>{try{classifyBuildReceipt({code:0},'reader');assert.fail('must reject');}catch(error){assert.equal(error.code,'BUILD_RECEIPT_CONTEXT_INVALID');assert.equal(error.message,'BUILD_RECEIPT_CONTEXT_INVALID');}assert.throws(()=>parseReceiptJSON('{SECRET_TEST_VALUE'),error=>error.code==='STAGE_A_INPUT_JSON_INVALID'&&!error.message.includes('SECRET'));});
test('A2 live path is hard blocked pending actual Stage A root-cause evidence',async()=>{
 assert.equal(A2_EXECUTION_RELEASED,false);const run=promisify(execFile);let value;
 try{await run(process.execPath,['scripts/step05-four-role-stage-a2-once.mjs','--execute-stage-a2-once','--approve-pinned-base-and-locked-npm-reads','--expected-revision','a'.repeat(40)]);}catch(e){value=JSON.parse(e.stdout);assert.equal(e.stderr,'');}
 assert.equal(value.code,'A2_BUILD_BLOCKED_EXACT_STAGE_A_CAUSE_UNKNOWN');
});
test('actual A2 and classifier CLIs are default OFF with no arguments',async()=>{
 const run=promisify(execFile);for(const file of ['scripts/step05-four-role-stage-a2-once.mjs','scripts/step05-stage-a-build-receipts.mjs']){let value;try{await run(process.execPath,[file]);}catch(e){value=JSON.parse(e.stdout);assert.equal(e.stderr,'');}assert.ok(['DEFAULT_OFF_OWNER_APPROVAL_REQUIRED','READ_ONLY_APPROVAL_REQUIRED'].includes(value.code));}
});
