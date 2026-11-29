// Actual Node24 CLI used in all four images; structured failures never contain exception text.
import {readFile,realpath,lstat} from 'node:fs/promises';import {resolve,dirname} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';import {createHash} from 'node:crypto';
import {ROLES,SDK_IMPORTS,entrypoint} from './step05-four-role-package-policy.mjs';
import {auditProductionTree} from './step05-four-role-package-tree.mjs';
import {installBuildGuard} from './step05-four-role-build-guard.mjs';
export function nodePolicy(version){
 const match=/^(\d+)\.(\d+)\.(\d+)$/.exec(version),node=match?{major:+match[1],minor:+match[2],patch:+match[3]}:{major:null,minor:null,patch:null};
 return {node,code:!match?'NODE_VERSION_UNKNOWN':node.major!==24?'NODE_MAJOR_UNSUPPORTED':node.minor<12?'NODE_MINOR_UNSUPPORTED':null};
}
const categories=new Set(['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_PACKAGE_PATH_NOT_EXPORTED','ERR_UNKNOWN_BUILTIN_MODULE','ERR_UNSUPPORTED_DIR_IMPORT','IMPORT_SIDE_EFFECT_DENIED']);
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
export async function checkImageImports({role,root=process.cwd()}={}){
 const policy=nodePolicy(process.versions.node),report={schema:'oldx.image-import-gate.v2',role:ROLES.includes(role)?role:'UNKNOWN',stage:'VERSION',node:policy.node,code:policy.code,failures:[],dependencyFailures:[],passed:false};
 const stop=code=>{report.code=code;return report;};let guard;
 try{
 if(policy.code)return report;
 if(!ROLES.includes(role))return stop('ROLE_INVALID');
 report.stage='ROOT';root=await realpath(root);
 if(root!==await realpath(resolve(dirname(fileURLToPath(import.meta.url)),'..')))return stop('IMAGE_ROOT_MISMATCH');
 if(process.env.OLDX_H2AH_ENABLED!=='false')return stop('DEFAULT_OFF_REQUIRED');
 report.stage='MANIFEST';
 const manifest=JSON.parse(await readFile(resolve(root,'deployment/four-role/'+role+'/copy-closure.json'),'utf8'));
 if(manifest.role!==role||manifest.entrypoint!==entrypoint(role)||!Array.isArray(manifest.files)||manifest.files.length<1||manifest.files.length>300||!manifest.files.includes(entrypoint(role))||new Set(manifest.files).size!==manifest.files.length)return stop('CLOSURE_INVALID');
 const files=[...new Set(manifest.files)],tasks=[];
 for(const file of files){
  if(!/^(?:features|functions|scripts)\/[A-Za-z0-9_./-]+\.mjs$/.test(file)||file.split('/').includes('..'))return stop('SOURCE_SCOPE_INVALID');
  tasks.push({kind:'source',specifier:file,url:pathToFileURL(resolve(root,file)).href});
 }
 report.stage='PROVENANCE';const provenance=JSON.parse(await readFile(resolve(root,'deployment/four-role/source-provenance.json'),'utf8'));
 if(provenance.role!==role||!/^[a-f0-9]{40}$/.test(provenance.sourceRevision??'')||!provenance.files)return stop('PROVENANCE_INVALID');
 for(const file of [...files,'package.json','package-lock.json']){
  try{if((await lstat(resolve(root,file))).isSymbolicLink()||hash(await readFile(resolve(root,file)))!==provenance.files[file])report.failures.push({kind:'source',specifier:file,category:'SOURCE_HASH_OR_TYPE_MISMATCH'});}
  catch{report.failures.push({kind:'source',specifier:file,category:'SOURCE_MISSING_OR_UNREADABLE'});}
 }
 for(const specifier of SDK_IMPORTS[role])tasks.push({kind:'package',specifier,url:specifier});
 report.sourceImports=files.length;report.packageImports=SDK_IMPORTS[role].length;
 report.stage='IMPORTS';guard=installBuildGuard();
 const results=await Promise.allSettled(tasks.map(task=>import(task.url)));
 results.forEach((value,i)=>{if(value.status==='rejected')report.failures.push({kind:tasks[i].kind,specifier:tasks[i].specifier,category:categories.has(value.reason?.code)?value.reason.code:'IMPORT_OR_EXPORT_FAILED'});});
 report.stage='PACKAGE_TREE';
 const production=await auditProductionTree({root});
 report.productionPackages=production.checked;report.dependencyFailures=production.errors;
 report.stage='COMPLETE';const effects=guard.finish();guard=null;
 if(effects.denied||effects.activeTimers)report.failures.push({kind:'side-effect',category:'IMPORT_SIDE_EFFECT_DENIED'});
 report.passed=report.failures.length===0&&production.passed;report.code=report.passed?'PASS':'IMPORT_OR_DEPENDENCY_FAILED';return report;
 }catch(error){return stop(error?.code==='ENOENT'?'INPUT_MISSING':error?.code==='EACCES'?'INPUT_PERMISSION_DENIED':error instanceof SyntaxError?'INPUT_JSON_INVALID':'CHECK_EXCEPTION_UNKNOWN');}
 finally{guard?.finish();}
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 const report=await checkImageImports({role:process.argv[2]});console.log(JSON.stringify(report));process.exitCode=report.passed?0:1;
}
