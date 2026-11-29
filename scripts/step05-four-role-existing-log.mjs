import {lstat,readFile} from 'node:fs/promises';import {resolve} from 'node:path';import {createHash} from 'node:crypto';
export const HISTORIC_DIR='/root/oldx-h2aw-runtime-selective-20261129T130105Z-27237dcd';
export const HISTORIC_SUMMARY_SHA='bda5f18c0d3edf020303558a7bcb174bcbc782760de50261cafe45f583e1c8b8';
const hash=b=>createHash('sha256').update(b).digest('hex');
export function classifyHistoricLog(text,publicFiles,packages){
 // Only exact public source paths or exact locked package names may leave this function.
 const paths=new Set(publicFiles),names=new Set(packages),found=new Set();
 for(const match of text.matchAll(/Cannot find (?:module|package)\s+['"]([^'"\r\n]{1,512})['"]/gi)){
  const name=match[1];
  if(name.startsWith('/app/')&&paths.has(name.slice(5)))found.add('SOURCE:'+name.slice(5));
  else if(names.has(name))found.add('PACKAGE:'+name);
 }
 if(found.size!==1)return {category:'REDACTED_UNKNOWN'};
 const [category,specifier]=[...found][0].split(/:(.*)/s);return {category,specifier};
}
async function privateRead(path,max){
 const info=await lstat(path);
 if(!info.isFile()||info.isSymbolicLink()||info.uid!==0||(info.mode&0o077)!==0||info.size>max)throw Error('HISTORIC_PRIVATE_INPUT_INVALID');
 return readFile(path);
}
export async function inspectExistingLog({sourceRoot}={}){
 if(process.getuid?.()!==0)throw Error('ROOT_ONLY');
 for(const path of ['/root',HISTORIC_DIR]){const st=await lstat(path);if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==0||(st.mode&0o077)!==0)throw Error('PRIVATE_DIRECTORY');}
 const raw=await privateRead(HISTORIC_DIR+'/summary.json',131072);
 if(hash(raw)!==HISTORIC_SUMMARY_SHA)throw Error('HISTORIC_PARENT_SHA');
 const summary=JSON.parse(raw),receiptRaw=await privateRead(HISTORIC_DIR+'/mediator-runtime.json',1048576),receipt=JSON.parse(receiptRaw);
 if(summary.outcome!=='STOP_PARTIAL_NO_AUTOMATIC_RETRY'||summary.failure?.code!=='RUNTIME_STOP'||summary.failure?.detail?.role!=='mediator'||
  summary.roles?.mediator?.stage!=='RUNTIME'||receipt.status!=='FAILED'||receipt.state?.ExitCode!==1||receipt.state?.OOMKilled!==false||receipt.cleanup?.status!=='REMOVED')throw Error('HISTORIC_CONTEXT_DRIFT');
 const files=JSON.parse(await readFile(resolve(sourceRoot,'deployment/four-role/mediator/copy-closure.json'),'utf8')).files;
 const lock=JSON.parse(await readFile(resolve(sourceRoot,'deployment/four-role/mediator/package-lock.json'),'utf8'));
 const packages=Object.keys(lock.packages).filter(Boolean).map(path=>path.split('node_modules/').at(-1));
 const logs=receipt.logs;
 if(logs?.exitCode!==0||logs.timedOut||logs.truncated||typeof logs.stdout!=='string'||typeof logs.stderr!=='string')throw Error('HISTORIC_LOG_INCOMPLETE');
 return {...classifyHistoricLog(logs.stdout+'\n'+logs.stderr,files,packages),summarySha256:hash(raw),runtimeReceiptSha256:hash(receiptRaw),
  trust:'PARENT_SHA_VERIFIED; LOCAL_RUNTIME_LOG_NOT_INDEPENDENTLY_HASH_PINNED'};
}
