// New candidate contexts only; frozen H2AJ/H2A* builders/markers are untouched.
import {mkdir,readFile,writeFile,realpath,lstat} from 'node:fs/promises';
import {resolve,relative,dirname,isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {auditFourRoles,collectModuleGraph} from './step05-four-role-source-audit.mjs';
import {ROLES,BUILD_CHECKS,RUNTIME_BASE} from './step05-four-role-package-policy.mjs';
export const digest=b=>createHash('sha256').update(b).digest('hex');
const outside=(root,target)=>{const rel=relative(root,target);return rel==='..'||rel.startsWith('../')||rel.startsWith('..\\')||isAbsolute(rel);};
const V2_RUNTIME_BASE='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/oldx-step05-v2-custom-base@sha256:c9c1c4093fd6ff1d1ef6d224a04808f607f7309021126962ad5e670f5efdaea3';

export async function prepareCandidateContext({root,role,target,sourceRevision,runtimeBase=RUNTIME_BASE}={}){
 if(runtimeBase!==RUNTIME_BASE&&runtimeBase!==V2_RUNTIME_BASE)throw Error('CONTEXT_RUNTIME_BASE');
 root=await realpath(root);target=resolve(target);
 if(!ROLES.includes(role)||!outside(root,target)||!/^[a-f0-9]{40}$/.test(sourceRevision))throw Error('CONTEXT_SCOPE');
 const report=await auditFourRoles({root});if(!report.passed)throw Error('FOUR_ROLE_AUDIT_FAILED');
 const graph=await collectModuleGraph(root,role),base='deployment/four-role/';
 const metadata=[base+role+'/package.json',base+role+'/package-lock.json',base+role+'/copy-closure.json',
  base+'Dockerfile.'+role,base+'Dockerfile.'+role+'.dockerignore',base+'manifest.json',base+'runtime-config.example.json'];
 const paths=[...graph.files.map(x=>x.file),...BUILD_CHECKS,...metadata],files={},inputs={};
 await mkdir(target); // Exclusive; no replacement of earlier attempts.
 for(const file of paths){
  if((await lstat(resolve(root,file))).isSymbolicLink())throw Error('CONTEXT_SYMLINK');
  let bytes=await readFile(resolve(root,file));
  if(runtimeBase===V2_RUNTIME_BASE&&file===base+'Dockerfile.'+role){
   const from='FROM --platform=linux/amd64 '+RUNTIME_BASE;
   const lines=bytes.toString('utf8').split('\n');
   if(lines.filter(line=>line===from).length!==1)throw Error('CONTEXT_RUNTIME_FROM');
   bytes=Buffer.from(lines.map(line=>line===from?'FROM --platform=linux/amd64 '+runtimeBase:line).join('\n'));
  }
  const out=resolve(target,file);
  await mkdir(dirname(out),{recursive:true});await writeFile(out,bytes,{flag:'wx'});inputs[file]=digest(bytes);
  if(file.endsWith('.mjs'))files[file]=inputs[file];
 }
 for(const name of ['package.json','package-lock.json'])files[name]=inputs[base+role+'/'+name];
 const provenance={v:1,role,sourceRevision,files,inputs};
 const bytes=JSON.stringify(provenance,null,2)+'\n';
 await writeFile(resolve(target,base+'source-provenance.json'),bytes,{flag:'wx'});
 return {role,sourceRevision,files:graph.files.length,context:target,provenanceSha256:digest(bytes)};
}
// Materialize actual COPY destinations for offline tests, not a Docker emulation claim.
export async function materializeApp({context,role,target}={}){
 await mkdir(target);const docker=await readFile(resolve(context,'deployment/four-role/Dockerfile.'+role),'utf8');
 for(const line of docker.split(/\r?\n/)){
  if(!line.startsWith('COPY ')||line.includes('--from=')||!line.includes('['))continue;
  const [source,dest]=JSON.parse(line.slice(line.indexOf('[')));
  if(!dest.startsWith('/app/')||dest.split('/').includes('..'))throw Error('COPY_DESTINATION');
  const out=resolve(target,dest.slice(5));await mkdir(dirname(out),{recursive:true});
  await writeFile(out,await readFile(resolve(context,source)),{flag:'wx'});
 }
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{
  const [flag,role,target]=process.argv.slice(2),root=process.cwd();
  if(flag!=='--prepare-clean-source-only'||!target)throw Error('FLAG');
  const git=args=>execFileSync('git',args,{cwd:root,encoding:'utf8'}).trim();
  if(git(['branch','--show-current'])!=='security-hardening-review'||git(['status','--porcelain']))throw Error('CLEAN_REVIEW_SOURCE_REQUIRED');
  console.log(JSON.stringify(await prepareCandidateContext({root,role,target,sourceRevision:git(['rev-parse','HEAD'])})));
 }catch{console.log(JSON.stringify({passed:false,category:'CANDIDATE_SOURCE_CONTEXT_STOP'}));process.exitCode=1;}
}
