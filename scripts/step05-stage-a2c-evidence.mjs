import {classifyBuildReceipt} from './step05-stage-a-build-receipts.mjs';
import {must} from './step05-four-role-candidate-support.mjs';
import {SDK_IMPORTS,packageName} from './step05-four-role-package-policy.mjs';
import {strictJSONObject} from './step05-stage-a2c-subprocess-contract.mjs';
export function classifyPlainFailure(result,role){
 const clean=(result.stdout+'\n'+result.stderr).replace(/\x1b\[[0-9;]*[A-Za-z]/g,'');
 let lastObservedStep=null,dockerfileLine=null,node=null,nodeError=null;const errors=new Set(),gates=new Set();let wrongFile=false;
 for(const raw of clean.split(/\r?\n/)){
  const step=/^#([0-9]{1,4})\s/.exec(raw);if(step)lastObservedStep=+step[1];
  const failed=/^#([0-9]{1,4})\s+ERROR:/.exec(raw);if(failed)errors.add(+failed[1]);
  const line=raw.replace(/^#[0-9]+\s+(?:[0-9.]+\s+)?/,'').trim();
  const location=/^Dockerfile\.(mediator|gateway|backend|reader):([0-9]{1,5})$/.exec(line);if(location){if(location[1]===role)dockerfileLine=+location[2];else wrongFile=true;}
  const start=line.indexOf('{');if(step&&start>=0)try{const p=JSON.parse(line.slice(start));if(p.passed===false&&p.role===role&&p.schema==='oldx.image-import-gate.v2')gates.add(+step[1]);}catch{}
  const version=/^Node\.js v([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})$/.exec(line);if(version)node={major:+version[1],minor:+version[2],patch:+version[3]};
  const error=/^code:\s*['"](ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND|ERR_PACKAGE_PATH_NOT_EXPORTED|ERR_UNSUPPORTED_DIR_IMPORT|EACCES|ENOENT)['"],?$/.exec(line);if(error)nodeError=error[1];
 }
 const dockerStep=errors.size===1?[...errors][0]:errors.size===0&&gates.size===1?[...gates][0]:null;
 const base={dockerStep,lastObservedStep,dockerfileLine,node,exitCode:Number.isInteger(result.code)?result.code:null,complete:!result.timedOut&&!result.overflow};
 if(result.timedOut)return {...base,category:'BUILD_TIMEOUT',exactCause:false};
 if(result.overflow)return {...base,category:'BUILD_OUTPUT_OVERFLOW',exactCause:false};
 if(wrongFile)return {...base,category:'AMBIGUOUS_OR_INVALID_GATE_REPORT',exactCause:false};
 if(result.code===1)try{const parsed=classifyBuildReceipt(result,role);if(parsed.classification==='STRUCTURED_GATE_FAILURE')return {...base,node:parsed.node??node,category:'STRUCTURED_IMPORT_GATE_FAILURE',stage:parsed.stage,codes:parsed.codes,exactCause:true};}catch{return {...base,category:'AMBIGUOUS_OR_INVALID_GATE_REPORT',exactCause:false};}
 return {...base,category:nodeError?'NODE_ERROR_CODE_OBSERVED':'BUILD_FAILURE_CAUSE_UNCLASSIFIED',...(nodeError?{codes:[nodeError]}:{}),exactCause:nodeError!==null};
}
export function acceptGateReport(text,role,expectedFiles,node){
 // Source-import stdout contains exactly one complete checker JSON object.
 const value=strictJSONObject(text);
 must(value.schema==='oldx.image-import-gate.v2'&&value.role===role&&value.passed===true&&value.code==='PASS'&&value.stage==='COMPLETE'&&
  value.sourceImports===expectedFiles&&Array.isArray(value.failures)&&value.failures.length===0&&Array.isArray(value.dependencyFailures)&&value.dependencyFailures.length===0&&
  value.packageImports===SDK_IMPORTS[role].length&&Number.isSafeInteger(value.productionPackages)&&value.productionPackages>=new Set(SDK_IMPORTS[role].map(packageName)).size&&value.productionPackages<=20000&&
  JSON.stringify(value.node)===JSON.stringify(node),'A2C_SOURCE_IMPORT_PREFLIGHT_FAILED');
 return {role,sourceImports:value.sourceImports,packageImports:value.packageImports,productionPackages:value.productionPackages,node:value.node};
}
export function safeCode(error){
 const code=error?.code;
 if(typeof code==='string'&&/^A2[CDEFGHIJ]_[A-Z0-9_]{1,96}$/.test(code))return code;
 if(['ENOENT','EACCES','ENOSPC','EEXIST'].includes(code))return 'A2C_LOCAL_'+code;
 if(['OWNERSHIP_OR_IMAGE_UNKNOWN','ISOLATION_UNKNOWN','OFF_CONTRACT'].includes(code))return 'A2C_'+code;
 if(error instanceof SyntaxError)return 'A2C_INPUT_JSON_INVALID';
 const sourceCodes={FOUR_ROLE_AUDIT_FAILED:'A2C_SOURCE_AUDIT_FAILED',CONTEXT_SCOPE:'A2C_CONTEXT_SCOPE',CONTEXT_SYMLINK:'A2C_CONTEXT_SYMLINK',COPY_DESTINATION:'A2C_COPY_DESTINATION'};
 if(sourceCodes[error?.message])return sourceCodes[error.message];
 return 'A2C_UNEXPECTED_ERROR';
}
export function npmFailure(result){
 const known=new Set(['ERESOLVE','ETARGET','EINTEGRITY','ENOENT','ECONNRESET','ENOTFOUND','CERT_HAS_EXPIRED','EAI_AGAIN','ETIMEDOUT','ENOSPC','EACCES','EBADENGINE']);
 const codes=[];for(const line of (result.stdout+'\n'+result.stderr).split(/\r?\n/)){const match=/^npm (?:error|ERR!) code ([A-Z0-9_]+)$/.exec(line.trim());if(match&&known.has(match[1]))codes.push(match[1]);}
 return {exitCode:Number.isInteger(result.code)?result.code:null,timedOut:result.timedOut,overflow:result.overflow,codes:[...new Set(codes)]};
}
