// Exactly ONE read-only interpretation of saved Stage A bytes; no Docker/SDK/network/process launch.
import {readFile,lstat} from 'node:fs/promises';import {createHash} from 'node:crypto';import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';
import {ROLES} from './step05-four-role-package-policy.mjs';
export const STAGE_A_SOURCE='e1df69f822f98b45666628a6c1a13ed3e33a5e21';
export const STAGE_A_SUMMARY_SHA='123a70082077ceda4ee37b4c02f2333e7d62dd311b283f6d5f1317d345fb181c';
export const STAGE_A_MARKER='/root/oldx-four-role-consolidated-candidates-20261129.marker';
const sha=b=>createHash('sha256').update(b).digest('hex');
class ReceiptFault extends Error{constructor(code){super(code);this.code=code;}}
export function parseReceiptJSON(raw){try{return JSON.parse(raw);}catch{throw new ReceiptFault('STAGE_A_INPUT_JSON_INVALID');}}
export const withReportHash=report=>({...report,reportSha256:sha(JSON.stringify(report))});
const codes=new Set(['IMAGE_IMPORT_CHECK_INVALID','NODE_VERSION_UNKNOWN','NODE_MAJOR_UNSUPPORTED','NODE_MINOR_UNSUPPORTED','ROLE_INVALID','IMAGE_ROOT_MISMATCH','DEFAULT_OFF_REQUIRED','CLOSURE_INVALID','SOURCE_SCOPE_INVALID','PROVENANCE_INVALID','SOURCE_HASH_OR_TYPE_MISMATCH','SOURCE_MISSING_OR_UNREADABLE','INPUT_MISSING','INPUT_PERMISSION_DENIED','INPUT_JSON_INVALID','CHECK_EXCEPTION_UNKNOWN','IMPORT_OR_DEPENDENCY_FAILED','ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_PACKAGE_PATH_NOT_EXPORTED','ERR_UNKNOWN_BUILTIN_MODULE','ERR_UNSUPPORTED_DIR_IMPORT','IMPORT_SIDE_EFFECT_DENIED','IMPORT_OR_EXPORT_FAILED','LOCK_PATH_SCOPE','REQUIRED_DEPENDENCY_NOT_LOCKED','PRODUCTION_PACKAGE_MISSING','PRODUCTION_PACKAGE_METADATA_INVALID','PRODUCTION_VERSION_MISMATCH','PACKAGE_EXPORT_SCOPE','PACKAGE_EXPORT_TARGET_MISSING']);
const stages=new Set(['VERSION','ROOT','MANIFEST','PROVENANCE','IMPORTS','PACKAGE_TREE','COMPLETE']);
const safe=code=>codes.has(code)?code:'REDACTED_UNKNOWN';
export function classifyBuildReceipt(receipt,role){
 if(!ROLES.includes(role)||receipt?.code!==1||receipt.timedOut!==false||receipt.overflow!==false||typeof receipt.stdout!=='string'||typeof receipt.stderr!=='string')throw new ReceiptFault('BUILD_RECEIPT_CONTEXT_INVALID');
 if(receipt.stdout.length+receipt.stderr.length>2*1024*1024)throw new ReceiptFault('BUILD_RECEIPT_OUTPUT_BOUND');
 const found=new Map();
 for(const line of (receipt.stdout+'\n'+receipt.stderr).split(/\r?\n/)){
  const clean=line.replace(/\x1b\[[0-9;]*[A-Za-z]/g,''),start=clean.indexOf('{');if(start<0||clean.length-start>131072)continue;
  let report;try{report=JSON.parse(clean.slice(start));}catch{continue;}
  if(report.passed!==false||!(report.category==='IMAGE_IMPORT_CHECK_INVALID'||report.schema==='oldx.image-import-gate.v2'||Array.isArray(report.failures)&&Array.isArray(report.dependencyFailures)))continue;
  if(report.role!==undefined&&report.role!==role)throw new ReceiptFault('BUILD_REPORT_ROLE_MISMATCH');
  let node=null;const match=typeof report.node==='string'?/^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/.exec(report.node):null;
  if(match)node={major:+match[1],minor:+match[2],patch:+match[3]};
  else if(report.node&&['major','minor','patch'].every(k=>Number.isInteger(report.node[k])&&report.node[k]>=0&&report.node[k]<=9999))node=Object.fromEntries(['major','minor','patch'].map(k=>[k,report.node[k]]));
  const failures=report.failures??[],dependencies=report.dependencyFailures??[];
  if(!Array.isArray(failures)||!Array.isArray(dependencies)||failures.length+dependencies.length>1024)throw new ReceiptFault('GATE_REPORT_SCHEMA');
  const result={role,stage:stages.has(report.stage)?report.stage:'OLD_STAGE_UNKNOWN',node,
   codes:[...new Set([...(report.category?[safe(report.category)]:[]),...(report.code?[safe(report.code)]:[]),...failures.map(x=>safe(x?.category)),...dependencies.map(x=>safe(x?.code))])].sort(),
   sourceFailures:failures.length,dependencyFailures:dependencies.length};
  found.set(JSON.stringify(result),result);
 }
 if(found.size>1)throw new ReceiptFault('MULTIPLE_DISTINCT_GATE_REPORTS');
 if(found.size===0)return {role,classification:'STRUCTURED_GATE_REPORT_NOT_RETAINED',node:null,codes:[]};
 const report=[...found.values()][0];return {...report,classification:report.codes.includes('IMAGE_IMPORT_CHECK_INVALID')?'EXACT_REASON_LOST_BY_OLD_CATCH':report.codes.includes('REDACTED_UNKNOWN')?'UNKNOWN_GATE_REASON':'STRUCTURED_GATE_FAILURE'};
}
async function privateFile(path,limit){const s=await lstat(path);if(!s.isFile()||s.isSymbolicLink()||s.uid!==0||(s.mode&0o077)||s.size>limit)throw new ReceiptFault('PRIVATE_FILE_INVALID');return readFile(path);}
export async function inspectStageA(){
 if(process.getuid?.()!==0)throw new ReceiptFault('ROOT_REQUIRED');
 const root=await lstat('/root');if(!root.isDirectory()||root.isSymbolicLink()||root.uid!==0||(root.mode&0o077))throw new ReceiptFault('ROOT_DIRECTORY_INVALID');
 const markerRaw=await privateFile(STAGE_A_MARKER,4096),marker=parseReceiptJSON(markerRaw);
 if(marker.sourceRevision!==STAGE_A_SOURCE||marker.scope!=='oldx.consolidated.local-candidates.v1'||!/^[a-f0-9]{24}$/.test(marker.attempt??''))throw new ReceiptFault('STAGE_A_MARKER_INVALID');
 const dir='/root/oldx-four-role-candidates-'+marker.attempt,st=await lstat(dir);
 if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o077))throw new ReceiptFault('STAGE_A_DIRECTORY_INVALID');
 const summaryRaw=await privateFile(dir+'/summary.json',131072);if(sha(summaryRaw)!==STAGE_A_SUMMARY_SHA)throw new ReceiptFault('STAGE_A_SUMMARY_SHA_MISMATCH');
 const summary=parseReceiptJSON(summaryRaw);
 if(summary.scope!==marker.scope||summary.sourceRevision!==STAGE_A_SOURCE||summary.outcome!=='CONSOLIDATED_FAILURES_NO_RETRY'||Object.keys(summary.roles??{}).sort().join()!==[...ROLES].sort().join())throw new ReceiptFault('STAGE_A_SUMMARY_CONTEXT_INVALID');
 const matrix=[];const snapshots=[];
 for(const role of ROLES){const r=summary.roles[role];if(r.image!=='NOT_BUILT'||r.startup!=='FAILED'||r.cleanup!=='NOT_CREATED'||r.primaryFailure!==role+'-BUILD_EXIT_NONZERO')throw new ReceiptFault('STAGE_A_ROLE_CONTEXT_INVALID');
  const path=dir+'/'+role+'-BUILD.json',raw=await privateFile(path,4*1024*1024);snapshots.push([path,sha(raw)]);matrix.push(classifyBuildReceipt(parseReceiptJSON(raw),role));}
 for(const [path,digest]of snapshots)if(sha(await privateFile(path,4*1024*1024))!==digest)throw new ReceiptFault('STAGE_A_RECEIPT_CHANGED');
 if(sha(await privateFile(STAGE_A_MARKER,4096))!==sha(markerRaw)||sha(await privateFile(dir+'/summary.json',131072))!==STAGE_A_SUMMARY_SHA)throw new ReceiptFault('STAGE_A_EVIDENCE_CHANGED');
 return {schema:'oldx.stage-a.safe-build-classification.v1',summaryVerified:true,matrix,trust:'PARENT_SHA_PINNED; BUILD_RECEIPTS_LOCAL_NOT_INDEPENDENTLY_PINNED',readOnly:true};
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 if(process.argv.slice(2).join()!=='--inspect-existing-stage-a-read-only'){console.log(JSON.stringify({code:'READ_ONLY_APPROVAL_REQUIRED'}));process.exitCode=1;}
 else try{const report=await inspectStageA();console.log(JSON.stringify(withReportHash(report)));}
 catch(error){console.log(JSON.stringify({code:error instanceof ReceiptFault?error.code:error instanceof SyntaxError?'STAGE_A_INPUT_JSON_INVALID':'STAGE_A_PRIVATE_EVIDENCE_INVALID_OR_UNAVAILABLE',readOnly:true}));process.exitCode=1;}
}
