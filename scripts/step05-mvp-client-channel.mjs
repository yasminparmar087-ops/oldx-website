// Appended to the existing probe module only for the authenticated client execution.
import {connect as connectOwner} from 'node:tls';
import {once as eventOnce} from 'node:events';
import {createInterface as ownerLines} from 'node:readline';
import {X509Certificate} from 'node:crypto';

async function runPrivateClient({host,port,cert,target,deadline}){
 const execution=process.env.CLOUD_RUN_EXECUTION;
 check(process.env.CLOUD_RUN_TASK_INDEX==='0'&&process.env.CLOUD_RUN_TASK_ATTEMPT==='0'&&
  execution?.startsWith('step05-probe-'+target.run+'-'),'EXECUTION');
 const socket=connectOwner({host,port,ca:cert,minVersion:'TLSv1.3',rejectUnauthorized:true});
 socket.setTimeout(60000,()=>socket.destroy());
 try{
  await eventOnce(socket,'secureConnect');
  check(socket.authorized&&socket.getPeerCertificate().raw.equals(new X509Certificate(cert).raw),'PIN');
  const lines=ownerLines({input:socket,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const read=async()=>{
   const {value,done}=await lines.next();
   check(!done&&value.length<=262144&&Date.now()<deadline,'CHANNEL');
   return JSON.parse(value);
  };
  const {challenge}=await read();
  check(/^[a-f0-9]{64}$/.test(challenge),'NONCE');
  const {identity}=await clientTransport('client',target,deadline,fetch,Date.now);
  const audience='urn:oldx:step05:'+challenge+':'+execution;
  let sequence=0;
  const exchange=async(kind,value)=>{
   socket.write(JSON.stringify({sequence,kind,value})+'\n');
   const reply=await read();
   check(reply.sequence===sequence++,'CHANNEL_ORDER');
   return reply.value;
  };
  const input=await exchange('hello',{execution,assertion:await identity(audience)});
  check(input.lifecycle.expiresAtMs===deadline,'DEADLINE');
  const rows=await journey({...input,target},{
   session:actor=>exchange('session',actor),
   observe:(label,phase)=>exchange(phase,label),
   intent:(label,digest)=>exchange('intent',{label,digest}),
   verify:(label,data)=>exchange('verify',{label,data})
  });
  check(await exchange('complete',rows)===true,'INCOMPLETE');
 }finally{socket.destroy();}
}
try{await runPrivateClient(JSON.parse(process.argv[1]));}
catch{process.exitCode=1;}
