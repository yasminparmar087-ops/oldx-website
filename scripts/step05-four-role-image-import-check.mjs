// Runs inside the actual nonroot Node24 image before BuildKit can finish it.
// All failures are aggregated; no source module listener, client or credentials are initialized.
import {readFile} from 'node:fs/promises';
import {resolve,relative} from 'node:path';
import {pathToFileURL} from 'node:url';
import {ROLES,SDK_IMPORTS,entrypoint} from './step05-four-role-package-policy.mjs';
import {auditProductionTree} from './step05-four-role-package-tree.mjs';
export async function checkImageImports({role,root=process.cwd()}={}){
 if(!ROLES.includes(role))throw Error('ROLE');
 const version=process.versions.node.split('.').map(Number);
 if(version[0]!==24||version[1]<12)throw Error('NODE24_REQUIRED');
 const manifest=JSON.parse(await readFile(resolve(root,'deployment/four-role/'+role+'/copy-closure.json'),'utf8'));
 if(manifest.role!==role||manifest.entrypoint!==entrypoint(role)||!Array.isArray(manifest.files)||manifest.files.length<1||manifest.files.length>300||!manifest.files.includes(entrypoint(role)))throw Error('CLOSURE');
 const files=[...new Set(manifest.files)],tasks=[];
 for(const file of files){
  if(!/^(?:features|functions|scripts)\/[A-Za-z0-9_./-]+\.mjs$/.test(file)||file.split('/').includes('..'))throw Error('SOURCE_SCOPE');
  tasks.push({kind:'source',specifier:file,url:pathToFileURL(resolve(root,file)).href});
 }
 for(const specifier of SDK_IMPORTS[role])tasks.push({kind:'package',specifier,url:specifier});
 const results=await Promise.allSettled(tasks.map(task=>import(task.url)));
 const failures=results.flatMap((value,i)=>value.status==='rejected'?[{kind:tasks[i].kind,specifier:tasks[i].specifier,
  category:['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_PACKAGE_PATH_NOT_EXPORTED','ERR_UNKNOWN_BUILTIN_MODULE'].includes(value.reason?.code)?value.reason.code:'IMPORT_OR_EXPORT_FAILED'}]:[]);
 const production=await auditProductionTree({root});
 return {role,node:process.versions.node,sourceImports:files.length,packageImports:SDK_IMPORTS[role].length,failures,
  productionPackages:production.checked,dependencyFailures:production.errors,passed:failures.length===0&&production.passed};
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{const report=await checkImageImports({role:process.argv[2]});console.log(JSON.stringify(report));process.exitCode=report.passed?0:1;}
 catch{console.log(JSON.stringify({passed:false,category:'IMAGE_IMPORT_CHECK_INVALID'}));process.exitCode=1;}
}
