// Aggregated Node24 source + exact Docker destination + lock/context audit.
// No application evaluation, package install, Docker, SDK, credentials or network.
import {readFile,readdir,lstat,realpath} from 'node:fs/promises';
import {resolve,relative,dirname,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {builtinModules} from 'node:module';
import * as vm from 'node:vm';
import {ROLES,SDK_IMPORTS,BUILD_CHECKS,RUNTIME_BASE,BUILDER_BASE,entrypoint,packageName} from './step05-four-role-package-policy.mjs';
const builtins=new Set(builtinModules.map(x=>x.replace(/^node:/,'')));
const hash=b=>createHash('sha256').update(b).digest('hex');
const gitBlob=text=>{const b=Buffer.from(text.replace(/\r\n/g,'\n'));return createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');};
const nativeFile='functions/staging-marketplace/four-role/firebase-native.mjs',bindingFile='functions/staging-marketplace/four-role/bindings.mjs';
const roleGatePins={[nativeFile]:'06e151d0453362901ccdda53c1f6f212d1aa7e05',[bindingFile]:'e75ccd0f2bc50e1b788d1a821c6058b10744bd72'};
const sdkAll=new Set(Object.values(SDK_IMPORTS).flat());
const clean=p=>p.split(sep).join('/');
async function exactFile(root,file){
 const full=resolve(root,file),rel=relative(root,full);
 if(rel==='..'||rel.startsWith('..'+sep)||rel.startsWith(sep))throw Error('OUTSIDE_ROOT');
 let current=root;
 for(const part of rel.split(sep)){
  const names=await readdir(current);if(!names.includes(part))throw Error('MISSING_OR_WRONG_CASE');
  current=resolve(current,part);if((await lstat(current)).isSymbolicLink())throw Error('SYMLINK');
 }
 const info=await lstat(full);if(!info.isFile()||info.size>1024*1024)throw Error('SOURCE_TYPE_OR_SIZE');
 return readFile(full,'utf8');
}
// Lexical tokens distinguish quoted/comment text from actual import() sites.
// Native V8 parses the complete module; uncertain computed imports fail closed.
export function dynamicImports(source){
 const tokens=[];let i=0;
 while(i<source.length){
  const c=source[i],n=source[i+1];
  if(/\s/.test(c)){i++;continue;}
  if(c==='/'&&n==='/'){while(i<source.length&&source[i]!=='\n')i++;continue;}
  if(c==='/'&&n==='*'){i+=2;while(i<source.length&&!(source[i]==='*'&&source[i+1]==='/'))i++;i+=2;continue;}
  if(c==='"'||c==="'"||c==='\x60'){
   const start=i,quote=c;i++;
   while(i<source.length){if(source[i]==='\\'){i+=2;continue;}if(source[i++]===quote)break;}
   const raw=source.slice(start,i);
   if(quote==='\x60'&&raw.includes('${')&&/\bimport\s*\(/.test(raw))tokens.push({type:'uncertainImport'});
   tokens.push({type:'string',raw});continue;
  }
  if(/[A-Za-z_$]/.test(c)){const start=i++;while(i<source.length&&/[A-Za-z0-9_$]/.test(source[i]))i++;tokens.push({type:'word',value:source.slice(start,i)});continue;}
  tokens.push({type:'punct',value:c});i++;
 }
 const out=[];
 // Only unescaped public module literals are statically accepted. Escaped or
 // computed expressions remain unresolved rather than being evaluated by an auditor.
 const literal=token=>token?.type==='string'?token.raw.match(/^(['"`])([A-Za-z0-9@._/-]+)\1$/)?.[2]??null:null;
 for(let p=0;p<tokens.length;p++){
  if(tokens[p].type==='uncertainImport'){out.push({specifier:null,kind:'dynamic'});continue;}
  if(['eval','Function','require'].includes(tokens[p].value)&&tokens[p+1]?.value==='('){out.push({specifier:null,kind:'dynamic'});continue;}
  if(tokens[p].type!=='word'||tokens[p].value!=='import'||tokens[p+1]?.value!=='('||tokens[p-1]?.value==='.')continue;
  let q=p+2,value='',valid=true;
  if(typeof literal(tokens[q])!=='string')valid=false;
  else {value=literal(tokens[q++]);while(tokens[q]?.value==='+'&&tokens[q+1]?.type==='string'){const part=literal(tokens[q+1]);if(typeof part!=='string')valid=false;else value+=part;q+=2;}}
  if(![')',','].includes(tokens[q]?.value))valid=false;
  out.push({specifier:valid?value:null,kind:'dynamic'});
 }
 return out;
}
export async function collectModuleGraph(root,role){
 if(!ROLES.includes(role)||!vm.SourceTextModule)throw Error('NODE_VM_MODULES_FLAG_REQUIRED');
 root=await realpath(root);const files=new Map(),edges=[],errors=[],queue=[entrypoint(role)],seen=new Set();
 let rolePolicy=true;
 for(const [file,pin]of Object.entries(roleGatePins)){
  try{if(gitBlob(await exactFile(root,file))!==pin)rolePolicy=false;}catch{rolePolicy=false;}
 }
 while(queue.length){
  const file=queue.shift();if(seen.has(file))continue;seen.add(file);
  if(seen.size>300){errors.push({code:'GRAPH_LIMIT',file});break;}
  let text,module;
  try{text=await exactFile(root,file);module=new vm.SourceTextModule(text,{identifier:file});}
  catch(error){errors.push({code:error instanceof SyntaxError?'MODULE_SYNTAX':'MISSING_OR_UNSAFE_SOURCE',file});continue;}
  files.set(file,{text,sha256:hash(text)});
  const requests=[...module.moduleRequests.map(x=>({specifier:x.specifier,kind:'static'})),...dynamicImports(text)];
  for(const request of requests){
   const edge={file,...request};edges.push(edge);const spec=request.specifier;
   if(spec===null){errors.push({code:'UNRESOLVED_COMPUTED_IMPORT',file});continue;}
   if(spec.startsWith('node:')||builtins.has(spec)){
    if(!builtins.has(spec.replace(/^node:/,'')))errors.push({code:'UNKNOWN_BUILTIN',file,specifier:spec});continue;
   }
   if(spec.startsWith('.')){
    const target=clean(relative(root,resolve(root,dirname(file),spec)));edge.target=target;
    if(!/^(?:features|functions|scripts)\/[A-Za-z0-9_./-]+\.mjs$/.test(target)||target.split('/').includes('..'))
     errors.push({code:'UNSUPPORTED_SOURCE_IMPORT',file,specifier:spec});
    else queue.push(target);
   }else{
    edge.package=packageName(spec);
    if(request.kind==='dynamic'&&file===nativeFile&&sdkAll.has(spec)){
     edge.roleGated=true;edge.required=SDK_IMPORTS[role].includes(spec);
     if(!rolePolicy)errors.push({code:'ROLE_GATED_IMPORT_POLICY_CHANGED',file,specifier:spec});
    }else edge.required=true;
   }
  }
 }
 // Link all valid module components with V8: catches actual named/re-export mismatches.
 {
  const modules=new Map(),synthetics=new Map();
  for(const [file,value]of files)modules.set(file,new vm.SourceTextModule(value.text,{identifier:file}));
  const linker=async(spec,referencing)=>{
   const edge=edges.find(e=>e.file===referencing.identifier&&e.kind==='static'&&e.specifier===spec);
   if(edge?.target)return modules.get(edge.target);
   if(spec.startsWith('node:')||builtins.has(spec)){
    if(!synthetics.has(spec)){const namespace=await import(spec);synthetics.set(spec,new vm.SyntheticModule(Object.keys(namespace),()=>{}));}
    return synthetics.get(spec);
   }
   throw Error('STATIC_PACKAGE_LINK_REQUIRES_INSTALLED_TREE');
  };
  for(const [file,module]of modules){
   if(module.status==='unlinked')try{await module.link(linker);}catch{errors.push({code:'NODE_LINK_OR_EXPORT_FAILURE',file});}
  }
 }
 return {role,files:[...files].map(([file,v])=>({file,sha256:v.sha256})).sort((a,b)=>a.file.localeCompare(b.file)),edges,errors};
}
function dockerCopies(text){
 const files=[],stages=[];
 for(const line of text.split(/\r?\n/).map(x=>x.trim())){
  if(!line.startsWith('COPY '))continue;
  if(line.startsWith('COPY --from=')){stages.push(line);continue;}
  const pos=line.indexOf('[');
  if(pos>=0){try{const args=JSON.parse(line.slice(pos));if(args.length!==2)throw Error();files.push({source:args[0],destination:args[1],line});}catch{files.push({invalid:true});}}
  else if(!/^COPY deployment\/four-role\/[a-z]+\/package.json deployment\/four-role\/[a-z]+\/package-lock.json \.\/$/.test(line))files.push({invalid:true});
 }
 return {files,stages};
}
export async function auditFourRoles({root=process.cwd()}={}){
 root=await realpath(root);const matrix=[];
 for(const role of ROLES){
  try{
  const graph=await collectModuleGraph(root,role),errors=[...graph.errors],base='deployment/four-role/';
  const docker=await readFile(resolve(root,base+'Dockerfile.'+role),'utf8'),copies=dockerCopies(docker);
  const pkg=JSON.parse(await readFile(resolve(root,base+role+'/package.json'),'utf8'));
  const lock=JSON.parse(await readFile(resolve(root,base+role+'/package-lock.json'),'utf8'));
  const closure=JSON.parse(await readFile(resolve(root,base+role+'/copy-closure.json'),'utf8'));
  const ignore=(await readFile(resolve(root,base+'Dockerfile.'+role+'.dockerignore'),'utf8')).split(/\r?\n/).map(x=>x.trim()).filter(x=>x&&!x.startsWith('#'));
  if(ignore[0]!=='**'||ignore.slice(1).some(rule=>!/^![A-Za-z0-9_./-]+$/.test(rule)||rule.includes('..')))errors.push({code:'DOCKERIGNORE_POLICY_UNSUPPORTED'});
  const destinations=new Map();
  for(const copy of copies.files){
   if(copy.invalid){errors.push({code:'COPY_SYNTAX'});continue;}
   if(!copy.line.includes('--chown=65532:65532')||!copy.line.includes('--chmod=0555'))errors.push({code:'COPY_OWNER_MODE',file:copy.source});
   destinations.set(copy.destination,copy.source);
   try{await exactFile(root,copy.source);}catch{errors.push({code:'COPY_SOURCE_MISSING',file:copy.source});}
   if(!ignore.includes('!'+copy.source))errors.push({code:'DOCKERIGNORE_MISSING_EXPLICIT_FILE',file:copy.source});
  }
  for(const {file}of graph.files)if(destinations.get('/app/'+file)!==file)errors.push({code:'IMAGE_MODULE_NOT_COPIED_TO_NODE_PATH',file});
  for(const file of [...BUILD_CHECKS,base+role+'/copy-closure.json'])if(destinations.get('/app/'+file)!==file)errors.push({code:'IMAGE_BUILD_CHECK_NOT_COPIED',file});
  if(!docker.includes('ENV OLDX_H2AH_ENABLED=false')||!docker.includes('RUN --network=none ["/nodejs/bin/node", "scripts/step05-four-role-image-import-check.mjs", "'+role+'"]'))errors.push({code:'IMAGE_IMPORT_OR_OFF_GATE_MISSING'});
  const actual=graph.files.map(x=>x.file).sort();
  if(JSON.stringify([...closure.files].sort())!==JSON.stringify(actual))errors.push({code:'CLOSURE_MANIFEST_DRIFT'});
  for(const required of SDK_IMPORTS[role])if(!pkg.dependencies?.[packageName(required)])errors.push({code:'UNDECLARED_ROLE_PACKAGE',specifier:required});
  if(pkg.type!=='module'||lock.lockfileVersion!==3||JSON.stringify(pkg.dependencies)!==JSON.stringify(lock.packages?.['']?.dependencies??{}))
   errors.push({code:'PACKAGE_LOCK_ROOT_DRIFT'});
  for(const [name,version]of Object.entries(pkg.dependencies??{}))if(!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version))errors.push({code:'UNPINNED_PRODUCTION_PACKAGE',specifier:name});
  for(const [path,entry]of Object.entries(lock.packages??{}))if(path&&(!/^https:\/\/registry\.npmjs\.org\//.test(entry.resolved??'')||!/^sha512-[A-Za-z0-9+/]+=*$/.test(entry.integrity??'')))errors.push({code:'LOCK_IMMUTABLE_PACKAGE_SOURCE_MISSING',file:path});
  if(!docker.includes('FROM --platform=linux/amd64 '+RUNTIME_BASE)||!docker.includes('USER 65532:65532')||
     !docker.includes('STOPSIGNAL SIGTERM')||
     !docker.includes('WORKDIR /app')||!docker.includes('ENTRYPOINT ["/nodejs/bin/node"]')||
     !docker.includes('CMD ["'+entrypoint(role)+'"]'))errors.push({code:'IMAGE_CONFIGURATION_DRIFT'});
  if(['mediator','backend'].includes(role)&&(!docker.includes(BUILDER_BASE)||copies.stages.length!==1||!docker.includes('--ignore-scripts')))errors.push({code:'PRODUCTION_DEPENDENCY_STAGE_DRIFT'});
  matrix.push({role,sourceImports:graph.files.length,staticImports:graph.edges.filter(e=>e.kind==='static').length,
   dynamicImports:graph.edges.filter(e=>e.kind==='dynamic'),packageImports:SDK_IMPORTS[role],sourceFiles:graph.files,
   copyInputs:copies.files.length,errors,passed:errors.length===0});
  }catch{matrix.push({role,errors:[{code:'ROLE_SOURCE_OR_METADATA_UNREADABLE'}],passed:false});}
 }
 return {schema:'oldx.four-role-source-audit.v1',node:process.versions.node,matrix,passed:matrix.every(r=>r.passed),imageRuntime:'NOT_VERIFIED'};
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 try{const report=await auditFourRoles();console.log(JSON.stringify(report,null,2));process.exitCode=report.passed?0:1;}
 catch{console.log(JSON.stringify({passed:false,code:'AUDIT_INPUT_OR_NODE_FLAGS_INVALID'}));process.exitCode=1;}
}
