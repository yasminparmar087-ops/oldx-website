import {readFile,lstat} from 'node:fs/promises';
import {resolve} from 'node:path';
// Validate the materialized production tree, not the owner's global node_modules.
// SDK entrypoint linking is separately exercised by the actual Node24 image guard.
export async function auditProductionTree({root}={}){
 const lock=JSON.parse(await readFile(resolve(root,'package-lock.json'),'utf8')),errors=[];let checked=0,optionalAbsent=0;
 const required=new Set(),queue=[''];
 while(queue.length){
  const parent=queue.shift(),entry=lock.packages[parent];if(!entry)continue;
  const names=new Set([...Object.keys(entry.dependencies??{}),...Object.keys(entry.peerDependencies??{}).filter(name=>!entry.peerDependenciesMeta?.[name]?.optional)]);
  for(const name of names){
   if(entry.optionalDependencies?.[name])continue;
   let cursor=parent,found;
   while(true){const candidate=(cursor?cursor+'/':'')+'node_modules/'+name;if(lock.packages[candidate]){found=candidate;break;}
    const pos=cursor.lastIndexOf('/node_modules/');if(pos>=0)cursor=cursor.slice(0,pos);else if(cursor)cursor='';else break;}
   if(!found){errors.push({code:'REQUIRED_DEPENDENCY_NOT_LOCKED',path:parent,name});continue;}
   if(!required.has(found)){required.add(found);queue.push(found);}
  }
 }
 for(const [path,entry]of Object.entries(lock.packages??{})){
  if(!path||entry.dev)continue;
  if(!/^(?:node_modules\/(?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+\/)*node_modules\/(?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+$/.test(path)){
   errors.push({code:'LOCK_PATH_SCOPE'});continue;
  }
  let pkg;
  try{pkg=JSON.parse(await readFile(resolve(root,path,'package.json'),'utf8'));}
  catch(error){if(error.code==='ENOENT'&&!required.has(path)){optionalAbsent++;continue;}errors.push({code:error.code==='ENOENT'?'PRODUCTION_PACKAGE_MISSING':'PRODUCTION_PACKAGE_METADATA_INVALID',path});continue;}
  checked++;
  if(pkg.version!==entry.version)errors.push({code:'PRODUCTION_VERSION_MISMATCH',path});
  const targets=[],invalid=Symbol('invalid-export-target');
  const select=(value,conditions)=>{
   if(typeof value==='string'||value===null)return value;
   if(Array.isArray(value)){let rejected=false;for(const item of value){const target=select(item,conditions);
    if(target===invalid||typeof target==='string'&&(!target.startsWith('./')||target.split('/').slice(1).some(x=>x==='..'||x==='node_modules'))){rejected=true;continue;}
    if(target!==undefined)return target;}return rejected?invalid:undefined;}
   if(value&&typeof value==='object')for(const [key,target]of Object.entries(value))if(conditions.has(key)){const selected=select(target,conditions);if(selected!==undefined)return selected;}
  };
  const visit=value=>{
   if(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).some(k=>k.startsWith('.'))){for(const target of Object.values(value))visit(target);return;}
   for(const mode of ['import','require']){
    const conditions=new Set(['node','node-addons',mode,'default',...(process.features.require_module?['module-sync']:[])]);
    const target=select(value,conditions);if(target===invalid)errors.push({code:'PACKAGE_EXPORT_SCOPE',path});else if(typeof target==='string'&&!target.includes('*')&&!target.endsWith('/'))targets.push(target);
   }
  };
  const exactExports=Object.hasOwn(pkg,'exports');
  if(exactExports)visit(pkg.exports);
  else if(pkg.main)targets.push(pkg.main);
  for(const target of new Set(targets)){
   if(target.includes('..')||target.startsWith('/')){errors.push({code:'PACKAGE_EXPORT_SCOPE',path});continue;}
   let exists=false;
   for(const suffix of exactExports?['']:['', '.js','.json','/index.js'])try{if((await lstat(resolve(root,path,target+suffix))).isFile())exists=true;}catch{}
   if(!exists)errors.push({code:'PACKAGE_EXPORT_TARGET_MISSING',path,target});
  }
 }
 return {checked,optionalAbsent,errors,passed:errors.length===0,nativeAndLazyReachability:'NOT_PROVEN'};
}
