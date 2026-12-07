// Inactive injected HTTPS transport. No global fetch, SDK, cookies, stored tokens,
// retries, Cloud Run IAM token minting or automatic route installation.
const commands=new Set(['save','owner','archive']),reads=new Set(['list','detail']);
const failure=()=>({status:503,body:{ok:false,error:{code:'ENFORCEMENT_UNAVAILABLE'}}});
export function createMarketplaceHttpTransport({enabled=false,origin,fetchRequest}={}){
 let base;
 try{const u=new URL(origin);if(u.protocol==='https:'&&!u.username&&!u.password&&u.pathname==='/'&&!u.search&&!u.hash)base=u.origin;}catch{}
 async function send(operation,body,{credential,signal}={},privateRequest=false){
  if(enabled!==true||!base||typeof fetchRequest!=='function'||!(privateRequest?commands:reads).has(operation))return failure();
  if(signal?.aborted)throw Error('CANCELLED');
  if(privateRequest&&(typeof credential!=='string'||credential.length>8192||!/^[-\w]+\.[-\w]+\.[-\w]+$/.test(credential)))return {status:401,body:{ok:false,error:{code:'AUTH_REQUIRED'}}};
  const payload=JSON.stringify(body);
  if(new TextEncoder().encode(payload).byteLength>(privateRequest?32768:4096))return {status:413,body:{ok:false,error:{code:'INVALID_REQUEST'}}};
  // A thrown/lost response propagates to the existing authenticated client,
  // which preserves the mutation requestId and reports OUTCOME_UNKNOWN.
  const answer=await fetchRequest(base+'/api/staging/marketplace/'+operation,{
   method:'POST',headers:{'content-type':'application/json',...(privateRequest?{authorization:'Bearer '+credential}:{})},
   body:payload,signal,credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'
  });
  if(!(answer instanceof Response)||answer.redirected||!/^application\/json(?:;\s*charset=utf-8)?$/i.test(answer.headers.get('content-type')??''))throw Error('INVALID_RESPONSE');
  const bytes=await readBoundedHttpBody(answer.body,65536,signal);
  return {status:answer.status,body:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))};
 }
 return Object.freeze({sendCommand:(op,body,ctx)=>send(op,body,ctx,true),sendRead:(op,body,ctx)=>send(op,body,ctx)});
}


export async function readBoundedHttpBody(body,limit,signal){
  const reader=body?.getReader();if(!reader)throw Error('INVALID_RESPONSE');
  const chunks=[];let size=0;
  const cancel=()=>{void reader.cancel().catch(()=>{});};
  signal?.addEventListener('abort',cancel,{once:true});
  if(signal?.aborted)cancel();
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)throw Error('INVALID_RESPONSE');chunks.push(value);if(signal?.aborted)throw Error('CANCELLED');}}
  finally{signal?.removeEventListener('abort',cancel);if(!signal?.aborted)cancel();}
  const bytes=new Uint8Array(size);let offset=0;for(const part of chunks){bytes.set(part,offset);offset+=part.byteLength;}
  if(signal?.aborted)throw Error('CANCELLED');
  return bytes;
}

// Fixed owner-approved route contract. The host supplies a same-origin
// HTTPS origin and an injected fetch. Worker and hold commands have no route.
export function createAccountDataRequestTransport({enabled=false,origin,fetchRequest,maxExportBytes}={}){
 let base;
 try{
  const url=new URL(origin);
  if(url.protocol==='https:'&&url.href===url.origin+'/')base=url.origin;
 }catch{}
 const prefix='/api/v1/me';
 return async(operation,input,{credential,signal}={})=>{
  if(enabled!==true||!base||typeof fetchRequest!=='function')return failure();
  if(signal?.aborted)throw Error('CANCELLED');
  if(typeof credential!=='string'||credential.length>8192||!/^[-\w]+\.[-\w]+\.[-\w]+$/.test(credential))
   return {status:401,body:{ok:false,error:{code:'AUTH_REQUIRED'}}};
  let path=prefix+'/data-requests',method='GET',body;
  if(operation==='create'||operation==='retainedHistory'){
   if(operation==='retainedHistory')path=prefix+'/retained-history';
   const fields=operation==='create'?['type','idempotencyKey']:['kind','threadId','expectedRevision','afterSequence','limit'];
   if(!input||Object.keys(input).length!==fields.length||!fields.every(key=>Object.hasOwn(input,key)))return failure();
   method='POST';body=JSON.stringify(input);
   if(new TextEncoder().encode(body).length>512)return failure();
  }else if(operation==='list'){
   if(!input||!Number.isInteger(input.pageSize)||input.pageSize<1||input.pageSize>20||
      input.cursor!==null&&(typeof input.cursor!=='string'||input.cursor.length>1024))return failure();
   const query=new URLSearchParams({pageSize:String(input.pageSize)});
   if(input.cursor!==null)query.set('cursor',input.cursor);
   path+='?'+query;
  }else{
   if(!['get','cancel','download'].includes(operation)||typeof input?.requestId!=='string'||
      !/^[a-f0-9]{64}$/.test(input.requestId))return failure();
   path+='/'+input.requestId;
   if(operation==='cancel'){path+='/cancel';method='POST';}
   if(operation==='download'){
    if(!Number.isSafeInteger(maxExportBytes)||maxExportBytes<1)return failure();
    path+='/download';
   }
  }
  const answer=await fetchRequest(base+path,{method,body,signal,credentials:'omit',cache:'no-store',
   redirect:'error',referrerPolicy:'no-referrer',headers:{authorization:'Bearer '+credential,
    ...(body?{'content-type':'application/json'}:{})}});
  if(!(answer instanceof Response)||answer.redirected||
     !/^application\/json(?:;\s*charset=utf-8)?$/i.test(answer.headers.get('content-type')??''))throw Error('INVALID_RESPONSE');
  const download=operation==='download'&&answer.status===200;
  const bytes=await readBoundedHttpBody(answer.body,download?maxExportBytes:65536,signal);
  return {status:answer.status,body:download?bytes:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))};
 };
}
