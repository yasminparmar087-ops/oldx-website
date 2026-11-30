// Structured stdout is the result channel; stderr is retained/classified, never blanket-suppressed.
import {createHash} from 'node:crypto';import {must} from './step05-four-role-candidate-support.mjs';
export const WINDOWS_STORAGE_SCHEMA='oldx.a2c.windows-storage.v2';
export function strictJSONObject(text){
 let value;try{value=JSON.parse(text);}catch{must(false,'A2C_SUBPROCESS_JSON_INVALID');}
 must(value!==null&&typeof value==='object'&&!Array.isArray(value),'A2C_SUBPROCESS_OBJECT_REQUIRED');
 // Native JSON grammar first; then detect duplicate decoded keys per object.
 const stack=[];
 for(let i=0;i<text.length;i++){
  const c=text[i];if(c==='{'||c==='['){stack.push(c==='{'?new Set():null);must(stack.length<=32,'A2C_SUBPROCESS_JSON_DEPTH');}
  else if(c==='}'||c===']')stack.pop();
  else if(c==='"'){const start=i++;for(;i<text.length;i++){if(text[i]==='\\'){i++;continue;}if(text[i]==='"')break;}
   let next=i+1;while(/\s/.test(text[next]??'')&&next<text.length)next++;
   if(text[next]===':'){const key=JSON.parse(text.slice(start,i+1)),keys=stack.at(-1);must(keys instanceof Set&&!keys.has(key),'A2C_SUBPROCESS_DUPLICATE_KEY');keys.add(key);}
  }
 }
 return value;
}
export function validateProcessCompletion(result,{limit=8192}={}){
 must(result&&result.code===0,'A2C_SUBPROCESS_EXIT_NOT_ZERO');
 must(result.timedOut===false&&result.overflow===false,'A2C_SUBPROCESS_INCOMPLETE');
 must(typeof result.stdout==='string'&&typeof result.stderr==='string'&&Buffer.byteLength(result.stdout)+Buffer.byteLength(result.stderr)<=limit,'A2C_SUBPROCESS_OUTPUT_BOUND');
 const text=result.stderr.replace(/\x1b\[[0-9;]*[A-Za-z]/g,'');let conflict=false;
 for(const line of text.split(/\r?\n/)){
  if(/^\s*(?:At line:\d+ char:\d+|CategoryInfo\s*:|FullyQualifiedErrorId\s*:|(?:Unhandled exception|Fatal error|ParserError|RuntimeException|Error)\s*:)/i.test(line))conflict=true;
  try{const e=JSON.parse(line.trim());if(e&&[WINDOWS_STORAGE_SCHEMA,'oldx.image-import-gate.v2'].includes(e.schema)&&(e.status==='STOP'||e.passed===false))conflict=true;}catch{}
 }
 must(!conflict,'A2C_SUBPROCESS_STDERR_CONFLICT');
 return {exitCode:0,complete:true,stderrPresent:result.stderr.length>0,stderrBytes:Buffer.byteLength(result.stderr),
  stderrSha256:createHash('sha256').update(result.stderr).digest('hex'),stderrClass:result.stderr.length?'UNCLASSIFIED_STDERR':'NONE'};
}
