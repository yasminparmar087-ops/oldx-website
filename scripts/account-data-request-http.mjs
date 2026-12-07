import {parseBoundedJson} from './bounded-json.mjs';
import {projectAccountDataRequest} from './firebase-account-data-request-repository.mjs';
import {copyRecord,safeId} from './isolated-firestore-context.mjs';
import {runVerifiedOperation} from './verified-operation.mjs';
import {validateDataRequest} from './data-request-policy.mjs';

const statuses={AUTH_REQUIRED:401,STEP_UP_REQUIRED:403,NOT_FOUND:404,VALIDATION_FAILED:400,
 CANCELLATION_CLOSED:409,CURSOR_INVALID:400,REQUEST_PENDING:409,IDEMPOTENCY_CONFLICT:409,RATE_LIMITED:429,
 OUTCOME_UNKNOWN:202,CANCELLED:408,DEADLINE_EXCEEDED:504,UNAVAILABLE:503};
const reply=(status,body)=>({status,headers:{'Content-Type':'application/json; charset=utf-8',
 'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',Vary:'Authorization'},body});
const failure=(status,code)=>reply(status,{ok:false,error:{code},...(code==='OUTCOME_UNKNOWN'?{retrySameRequest:true}:{})});

function listQuery(query){
 if(query===null||typeof query!=='string'||query.length>1100)return null;
 const params=new URLSearchParams(query),keys=[...params.keys()];
 if(keys.length!==new Set(keys).size||keys.some(key=>!['pageSize','cursor'].includes(key)))return null;
 const pageSize=params.get('pageSize')??'20',cursor=params.get('cursor');
 if(!/^(?:[1-9]|1[0-9]|20)$/.test(pageSize)||cursor!==null&&(!cursor||cursor.length>1024))return null;
 return {pageSize:Number(pageSize),cursor};
}

function retainedInput(value){
 const row=copyRecord(value,['kind','threadId','expectedRevision','afterSequence','limit']);
 return row&&['product','provider'].includes(row.kind)&&safeId(row.threadId)&&
  Number.isInteger(row.expectedRevision)&&row.expectedRevision>0&&row.expectedRevision<=9999&&
  Number.isInteger(row.afterSequence)&&row.afterSequence>=0&&row.afterSequence<row.expectedRevision&&
  Number.isInteger(row.limit)&&row.limit>=1&&row.limit<=20?row:null;
}

function retainedPage(value,input){
 const page=copyRecord(value,['ok','messages','throughSequence','hasMore']);
 const through=Math.min(input.expectedRevision,input.afterSequence+input.limit);
 if(page?.ok!==true||page.throughSequence!==through||
    page.hasMore!==(through<input.expectedRevision)||!Array.isArray(page.messages)||
    page.messages.length>input.limit)return null;
 let after=input.afterSequence;
 const messages=[];
 for(const message of page.messages){
  const named=Object.hasOwn(message??{},'displayName');
  const row=copyRecord(message,named?['sequence','sender','text','displayName']:['sequence','sender','text']);
  if(!row||!Number.isInteger(row.sequence)||row.sequence<=after||row.sequence>through||
     !['self','peer'].includes(row.sender)||typeof row.text!=='string'||row.text.length>2000||
     named&&(row.sender!=='peer'||row.displayName!=='Deleted User'))return null;
  messages.push(row);
  after=row.sequence;
 }
 return {...page,messages};
}

// Explicit composition only. The router supplies the matched operation and path
// ID, and bounds the buffered body. The verifier supplies trusted auth freshness.
export function createAccountDataRequestHttp({
 enabled=false,processingEnabled=false,maxExportBytes,createRetainedReader,verifyFirebaseToken,verifyStepUp,consumeRateLimit,createRepository,timeoutMs=5000,now=Date.now
}={}){
 return Object.freeze({async handle(operation,request,{requestId,signal}={}){
  if(enabled!==true)return failure(503,'UNAVAILABLE');
  if(!['create','get','list','cancel','download','retainedHistory'].includes(operation)||
     ['cancel','download','retainedHistory'].includes(operation)&&processingEnabled!==true)return failure(404,'NOT_FOUND');
  const create=operation==='create',cancel=operation==='cancel',download=operation==='download';
  const mutation=create||cancel,retained=operation==='retainedHistory',post=mutation||retained;
  if(download&&(!Number.isSafeInteger(maxExportBytes)||maxExportBytes<1))return failure(503,'UNAVAILABLE');
  const r=copyRecord(request,post?['method','headers','body']:['method','headers','query']);
  if(!r)return failure(400,'VALIDATION_FAILED');
  if(r.method!==(post?'POST':'GET'))return failure(405,'METHOD_NOT_ALLOWED');
  let headers;
  try{headers=new Headers(r.headers);}catch{return failure(400,'VALIDATION_FAILED');}
  const authorization=headers.get('authorization')??'';
  const token=authorization.length<=8192&&/^Bearer ([-\w]+\.[-\w]+\.[-\w]+)$/.exec(authorization)?.[1];
  if(!token)return failure(401,'AUTH_REQUIRED');
  let input;
  if(create||retained){
   if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(headers.get('content-type')??'')||
      headers.has('content-encoding')&&headers.get('content-encoding')!=='identity')
    return failure(415,'UNSUPPORTED_MEDIA_TYPE');
   const parsed=parseBoundedJson(r.body,{maxBytes:512});
   if(!parsed.ok)return failure(parsed.code==='BODY_TOO_LARGE'?413:400,parsed.code);
   input=retained?retainedInput(parsed.value):copyRecord(parsed.value,['type','idempotencyKey']);
   if(!input||!retained&&!validateDataRequest(input).ok)return failure(400,'VALIDATION_FAILED');
  }else if(operation==='list'){
   input=listQuery(r.query);
   if(!input)return failure(400,'VALIDATION_FAILED');
  }else{
   if((cancel?r.body!=='':r.query!=='')||typeof requestId!=='string'||!/^[a-f0-9]{64}$/.test(requestId))
    return failure(400,'VALIDATION_FAILED');
   input={requestId};
  }
  if(![verifyFirebaseToken,consumeRateLimit,retained?createRetainedReader:createRepository].every(fn=>typeof fn==='function')||
     (create||download)&&typeof verifyStepUp!=='function')return failure(503,'UNAVAILABLE');
  let identity;
  const result=await runVerifiedOperation({credential:token,signal,timeoutMs,now,
   authenticate:async(credential,context)=>{
    identity=await verifyFirebaseToken(credential,{...context,checkRevoked:true});
    return identity;
   },
   run:async context=>{
    const scope={signal:context.signal,deadlineAt:context.deadlineAt};
    const rate=copyRecord(await consumeRateLimit({actorUid:context.actorUid,
     operation:'accountDataRequests.'+operation},scope),['allowed']);
    context.checkpoint();
    if(!rate||typeof rate.allowed!=='boolean')return {ok:false,code:'UNAVAILABLE'};
    if(!rate.allowed)return {ok:false,code:'RATE_LIMITED'};
    if((create||download)&&await verifyStepUp({identity,type:download?'export':input.type},scope)!==true)
     return {ok:false,code:'STEP_UP_REQUIRED'};
    context.checkpoint();
    if(retained){
     const read=createRetainedReader({authenticate:()=>({uid:context.actorUid}),
      timeoutMs:Math.max(1,context.deadlineAt-now())});
     return typeof read==='function'?read(input,{signal:context.signal}):{ok:false,code:'UNAVAILABLE'};
    }
    const repository=createRepository({authenticate:()=>({uid:context.actorUid}),
     timeoutMs:Math.max(1,context.deadlineAt-now())});
    if(processingEnabled===true&&repository?.processingEnabled!==true||typeof repository?.[operation]!=='function')return {ok:false,code:'UNAVAILABLE'};
    if(mutation)context.markMutationAttempted();
    return repository[operation](input,{signal:context.signal});
   }});
  if(result?.ok!==true){
   const code=retained&&result?.code==='DENIED'?'NOT_FOUND':Object.hasOwn(statuses,result?.code)?result.code:'UNAVAILABLE';
   return failure(statuses[code],code);
  }
  if(retained){
   const page=retainedPage(result,input);
   return page?reply(200,page):failure(503,'UNAVAILABLE');
  }
  if(download){
   if(!(result.bytes instanceof Uint8Array)||!result.bytes.byteLength||result.bytes.byteLength>maxExportBytes)
    return failure(503,'UNAVAILABLE');
   return {status:200,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'private, no-store',
    'X-Content-Type-Options':'nosniff','Content-Disposition':'attachment; filename="bajuto-data.json"',Vary:'Authorization'},
    body:result.bytes};
  }
  if(operation==='list'){
   const rows=copyRecord(result,['ok','items','nextCursor']);
   if(!rows||!Array.isArray(rows.items)||rows.items.length>input.pageSize||
      rows.nextCursor!==null&&(typeof rows.nextCursor!=='string'||!rows.nextCursor||rows.nextCursor.length>1024))
    return failure(503,'UNAVAILABLE');
   const items=rows.items.map(projectAccountDataRequest);
   if(items.some(item=>!item))return failure(503,'UNAVAILABLE');
   return reply(200,{ok:true,items,nextCursor:rows.nextCursor});
  }
  const row=projectAccountDataRequest(copyRecord(result,['ok','request'])?.request);
  return row&&(create?row.type===input.type:row.requestId===requestId)&&(!cancel||row.status==='cancelled')?
   reply(create?202:200,{ok:true,request:row}):failure(503,'UNAVAILABLE');
 }});
}

// Host-side adapter for the existing authenticated privacy contract. No
// service initialization, public activation or mutating worker routes.
export function createAccountDataRequestFetchHandler(options={}){
 const handler=createAccountDataRequestHttp(options);
 const wrap=result=>new Response(result.body instanceof Uint8Array?result.body:JSON.stringify(result.body),
  {status:result.status,headers:result.headers});
 return async function fetchPrivacy(request){
  if(options.enabled!==true)return wrap(failure(503,'UNAVAILABLE'));
  if(!(request instanceof Request))return wrap(failure(400,'VALIDATION_FAILED'));
  const {pathname,search}=new URL(request.url),root='/api/v1/me/data-requests';
  let operation,requestId;
  if(pathname===root){
   if(request.method==='POST'&&!search)operation='create';
   else if(request.method==='GET')operation='list';
  }else if(pathname==='/api/v1/me/retained-history'&&request.method==='POST'&&!search)operation='retainedHistory';
  else if(pathname.startsWith(root+'/')&&!search){
   const match=/^([a-f0-9]{64})(?:\/(cancel|download))?$/.exec(pathname.slice(root.length+1));
   if(match){requestId=match[1];operation=match[2]??'get';}
  }
  if(!operation)return wrap(failure(404,'NOT_FOUND'));
  const headers=request.headers,post=request.method==='POST';
  let input={method:request.method,headers,query:search.slice(1)};
  if(post){
   const reader=request.body?.getReader();
   let body='';
   if(reader){
    const decoder=new TextDecoder('utf-8',{fatal:true});
    let bytes=0;
    try{
     for(;;){
      if(request.signal.aborted)return wrap(failure(408,'CANCELLED'));
      const {value,done}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>512)return wrap(failure(413,'BODY_TOO_LARGE'));
      body+=decoder.decode(value,{stream:true});
     }
     body+=decoder.decode();
    }catch{return wrap(failure(400,'VALIDATION_FAILED'));}
    finally{void reader.cancel().catch(()=>{});}
   }
   input={method:request.method,headers,body};
  }
  return wrap(await handler.handle(operation,input,{requestId,signal:request.signal}));
 };
}
