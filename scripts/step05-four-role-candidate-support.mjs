import {spawn} from 'node:child_process';
import {posix} from 'node:path';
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
export const plainMap=value=>value!==null&&typeof value==='object'&&Object.getPrototypeOf(value)===Object.prototype;
export const emptyMap=value=>value==null||(plainMap(value)&&Reflect.ownKeys(value).length===0);
export const emptyList=value=>value==null||(Array.isArray(value)&&value.length===0);
export function noPublishedPorts(ports){
 if(ports==null)return true;if(!plainMap(ports))return false;
 return Object.entries(ports).every(([key,value])=>{const m=/^([1-9][0-9]{0,4})\/(tcp|udp|sctp)$/.exec(key);return m&&+m[1]<=65535&&(value===null||(Array.isArray(value)&&value.length===0));});
}
function safeMountPath(value){return typeof value==='string'&&value.startsWith('/')&&!value.split('/').some(x=>x==='.'||x==='..')?posix.normalize(value).replace(/\/$/,''):null;}
function readOnlyOptions(value){if(typeof value!=='string')return false;const tokens=value.split(',');return tokens.includes('ro')&&tokens.every(x=>x==='ro'||x==='rprivate')&&new Set(tokens).size===tokens.length;}
export function verifyMounts(state,mount){
 const h=state.HostConfig;
 must(emptyList(h.Mounts)&&emptyMap(h.Tmpfs)&&emptyList(h.VolumesFrom),'ISOLATION_UNKNOWN');
 if(!mount){must(emptyList(h.Binds)&&emptyList(state.Mounts),'ISOLATION_UNKNOWN');return;}
 const expected=safeMountPath(mount),m=state.Mounts?.[0];
 must(expected&&Array.isArray(state.Mounts)&&state.Mounts.length===1&&m.Type==='bind'&&safeMountPath(m.Source)===expected&&m.Destination==='/app'&&m.RW===false&&
  (m.Mode==null||readOnlyOptions(m.Mode))&&[undefined,null,'','rprivate'].includes(m.Propagation)&&Array.isArray(h.Binds)&&h.Binds.length===1,'A2C_SOURCE_MOUNT_DRIFT');
 const parts=typeof h.Binds[0]==='string'?h.Binds[0].split(':'):[];
 must(parts.length===3&&safeMountPath(parts[0])===expected&&parts[1]==='/app'&&readOnlyOptions(parts[2]),'A2C_SOURCE_MOUNT_DRIFT');
}
function verifySessionPolicyWithLogOptions(state,{scope,source,nodePath,args},compression){
 const h=state.HostConfig,log=h.LogConfig,config=log?.Config;
 must(state.Config.Labels['oldx.a2c.scope']===scope&&state.Config.Labels['oldx.a2c.source']===source&&h.RestartPolicy?.Name==='no'&&[undefined,null,0].includes(h.RestartPolicy.MaximumRetryCount)&&
  log?.Type==='local'&&plainMap(config)&&Object.keys(config).length===(compression===undefined?2:3)&&Object.hasOwn(config,'max-size')&&Object.hasOwn(config,'max-file')&&
  (compression===undefined?!Object.hasOwn(config,'compress'):Object.hasOwn(config,'compress')&&config.compress===compression)&&['1m','1M','1048576','1024k','1024K'].includes(config['max-size'])&&config['max-file']==='1','A2C_CONTAINER_POLICY_DRIFT');
 if(nodePath)must(JSON.stringify(state.Config.Entrypoint)===JSON.stringify([nodePath])&&JSON.stringify(state.Config.Cmd)===JSON.stringify(args),'A2C_PROBE_COMMAND_DRIFT');
}
export function verifySessionPolicy(state,expected={}){
 return verifySessionPolicyWithLogOptions(state,expected,'false');
}
// The separately authorized historical A2E cleanup validates its original inspect shape.
export function verifyHistoricalA2EContainerPolicy(state,expected){
 return verifySessionPolicyWithLogOptions(state,expected,undefined);
}
export function verifyContainer(state,{id,image,attempt,role,mount}){
 must(plainMap(state)&&state.Id===id&&state.Image===image&&state.Config?.Labels?.['oldx.repair.attempt']===attempt&&state.Config?.Labels?.['oldx.repair.role']===role,'OWNERSHIP_OR_IMAGE_UNKNOWN');
 const h=state.HostConfig;
 must(h&&state.Config.User==='65532:65532'&&Array.isArray(state.Config.Env)&&state.Config.Env.every(x=>typeof x==='string')&&state.Config.Env.filter(x=>x.startsWith('OLDX_H2AH_ENABLED=')).length===1&&state.Config.Env.includes('OLDX_H2AH_ENABLED=false')&&h.NetworkMode==='none'&&h.ReadonlyRootfs===true&&
  emptyMap(h.PortBindings)&&[undefined,null,false].includes(h.PublishAllPorts)&&h.PidsLimit===128&&h.Memory===805306368&&h.MemorySwap===805306368&&h.NanoCpus===1000000000&&
  Array.isArray(h.CapDrop)&&h.CapDrop.includes('ALL')&&emptyList(h.CapAdd)&&[undefined,null,false].includes(h.Privileged)&&emptyList(h.Devices)&&emptyList(h.DeviceRequests)&&
  Array.isArray(h.SecurityOpt)&&h.SecurityOpt.length>0&&h.SecurityOpt.every(x=>x==='no-new-privileges'||x==='no-new-privileges:true'),'ISOLATION_UNKNOWN');
 verifyMounts(state,mount);
 if(state.NetworkSettings!=null){const n=state.NetworkSettings;must(plainMap(n)&&noPublishedPorts(n.Ports)&&(n.Networks==null||(plainMap(n.Networks)&&Object.keys(n.Networks).every(k=>k==='none'))),'ISOLATION_UNKNOWN');
  for(const endpoint of [n,...Object.values(n.Networks??{})])must(plainMap(endpoint)&&['Gateway','IPAddress','IPv6Gateway','GlobalIPv6Address'].every(k=>[undefined,null,''].includes(endpoint[k])),'ISOLATION_UNKNOWN');}
 return state;
}
export function confirmedContainerAbsent(result,target){
 return result?.code===1&&result.timedOut===false&&result.overflow===false&&typeof result.stdout==='string'&&typeof result.stderr==='string'&&['','[]'].includes(result.stdout.trim())&&
  ['Error: No such object: ','error: no such object: ','Error: No such container: ','Error response from daemon: No such container: '].some(prefix=>result.stderr.trim()===prefix+target);
}
export function primaryWithCleanup(primary,cleanup){return {primaryFailure:primary??(cleanup==='REMOVED'?null:'CLEANUP_UNKNOWN'),cleanup};}
export function verifyOffProbe(probe,role){
 must(probe.role===role&&probe.health===200&&probe.product===503&&probe.state==='OFF'&&probe.uid===65532&&probe.node===24,'OFF_CONTRACT');
}
export const PROBE=String.raw`const role=process.argv[1];let last;for(let i=0;i<40;i++){try{const a=await fetch('http://127.0.0.1:8080/healthz',{signal:AbortSignal.timeout(500)});const j=await a.json();const b=await fetch('http://127.0.0.1:8080/api/products',{method:'POST',signal:AbortSignal.timeout(500)});console.log(JSON.stringify({role:j.role,health:a.status,state:j.state,product:b.status,uid:process.getuid(),node:Number(process.versions.node.split('.')[0])}));process.exit(0);}catch{await new Promise(r=>setTimeout(r,100));}}process.exit(1);`;
