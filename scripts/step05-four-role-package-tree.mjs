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
  catch{if(!required.has(path)){optionalAbsent++;continue;}errors.push({code:'PRODUCTION_PACKAGE_MISSING',path});continue;}
  checked++;
  if(pkg.version!==entry.version)errors.push({code:'PRODUCTION_VERSION_MISMATCH',path});
  const targets=[];
  const visit=value=>{
   if(typeof value==='string'){if(!value.includes('*')&&!value.endsWith('/'))targets.push(value);return;}
   if(Array.isArray(value)){value.forEach(visit);return;}
   if(value&&typeof value==='object')for(const [key,target]of Object.entries(value))
    if(key.startsWith('.')||['node','import','require','default'].includes(key))visit(target);
  };
  if(pkg.exports)visit(pkg.exports); // Excludes browser/types and wildcard substitutions.
  else if(pkg.main)targets.push(pkg.main);
  for(const target of new Set(targets)){
   if(target.includes('..')||target.startsWith('/')){errors.push({code:'PACKAGE_EXPORT_SCOPE',path});continue;}
   let exists=false;
   for(const suffix of ['', '.js','.json','/index.js'])try{if((await lstat(resolve(root,path,target+suffix))).isFile())exists=true;}catch{}
   if(!exists)errors.push({code:'PACKAGE_EXPORT_TARGET_MISSING',path,target});
  }
 }
 return {checked,optionalAbsent,errors,passed:errors.length===0,nativeAndLazyReachability:'NOT_PROVEN'};
}
