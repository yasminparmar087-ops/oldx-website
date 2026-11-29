import {spawn} from 'node:child_process';
export class CandidateStop extends Error{constructor(code){super(code);this.code=code;}}
export function must(value,code){if(!value)throw new CandidateStop(code);}
export function commandFailure(result,stage){
 if(result.timedOut)return stage+'_TIMEOUT';if(result.overflow)return stage+'_OUTPUT_OVERFLOW';
 if(result.code!==0)return stage+'_EXIT_NONZERO';return null;
}
export async function boundedCommand(command,args,{cwd,timeout=30000,limit=1048576,input,env=process.env}={}){
 return new Promise(resolve=>{
  let stdout=[],stderr=[],size=0,timedOut=false,overflow=false,spawnFailed=false;
  const child=spawn(command,args,{cwd,env,stdio:['pipe','pipe','pipe']});
  const timer=setTimeout(()=>{timedOut=true;child.kill('SIGKILL');},timeout);
  const accept=(parts,b)=>{size+=b.length;if(size>limit){overflow=true;child.kill('SIGKILL');}else parts.push(b);};
  child.stdout.on('data',b=>accept(stdout,b));child.stderr.on('data',b=>accept(stderr,b));
  child.on('error',()=>{spawnFailed=true;});child.stdin.on('error',()=>{});child.stdin.end(input);
  child.on('close',code=>{clearTimeout(timer);resolve({code:spawnFailed?-1:code,timedOut,overflow,stdout:Buffer.concat(stdout).toString(),stderr:Buffer.concat(stderr).toString()});});
 });
}
export function verifyContainer(state,{id,image,attempt,role}){
 must(state.Id===id&&state.Image===image&&state.Config?.Labels?.['oldx.repair.attempt']===attempt&&state.Config?.Labels?.['oldx.repair.role']===role,'OWNERSHIP_OR_IMAGE_UNKNOWN');
 const h=state.HostConfig;
 must(state.Config.User==='65532:65532'&&state.Config.Env.includes('OLDX_H2AH_ENABLED=false')&&h.NetworkMode==='none'&&h.ReadonlyRootfs===true&&
  !h.PortBindings&&!h.Binds&&!state.Mounts?.length&&h.PidsLimit===128&&h.Memory===805306368&&h.MemorySwap===805306368&&h.NanoCpus===1000000000&&
  h.CapDrop?.includes('ALL')&&h.SecurityOpt?.some(x=>x==='no-new-privileges'||x==='no-new-privileges:true'),'ISOLATION_UNKNOWN');
 return state;
}
export function primaryWithCleanup(primary,cleanup){return {primaryFailure:primary??(cleanup==='REMOVED'?null:'CLEANUP_UNKNOWN'),cleanup};}
export function verifyOffProbe(probe,role){
 must(probe.role===role&&probe.health===200&&probe.product===503&&probe.state==='OFF'&&probe.uid===65532&&probe.node===24,'OFF_CONTRACT');
}
export const PROBE=String.raw`const role=process.argv[1];let last;for(let i=0;i<40;i++){try{const a=await fetch('http://127.0.0.1:8080/healthz',{signal:AbortSignal.timeout(500)});const j=await a.json();const b=await fetch('http://127.0.0.1:8080/api/products',{method:'POST',signal:AbortSignal.timeout(500)});console.log(JSON.stringify({role:j.role,health:a.status,state:j.state,product:b.status,uid:process.getuid(),node:Number(process.versions.node.split('.')[0])}));process.exit(0);}catch{await new Promise(r=>setTimeout(r,100));}}process.exit(1);`;
