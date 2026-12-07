import {createHash,randomUUID} from 'node:crypto';
import {authorizeAdminRequest} from './authz.mjs';
import {createAdminPageToken,verifyAdminPageToken} from './page-token.mjs';
import {handleAdminRequest} from './http-handler.mjs';
import {parseAdminListQuery} from './list-query.mjs';
import {validateBackendConfig} from './config-guard.mjs';
import {copyRecord,privacyRestricted} from '../../scripts/isolated-firestore-context.mjs';

const routes=new Map([
 ['/api/admin/notifications/preview','notifications.preview'],
 ['/api/admin/notifications/history','notifications.history'],
 ['/api/admin/notifications/publish','notifications.publish'],
 ['/api/v1/me/announcements','announcements.read']
]);
const audiences=['all','stores','providers','single'];
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(value);
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const text=(value,max)=>typeof value==='string'&&value.length<=max&&value.trim().length>0&&
 !/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(value);
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Vary':'Authorization'};
const respond=(status,payload)=>Response.json(payload,{status,headers});
const fail=(status,code)=>respond(status,{ok:false,error:{code}});
const success=data=>respond(200,{ok:true,data});
const draftKeys=['audience','recipient','title','message'];
function draft(input){
 const value=copyRecord(input,draftKeys);
 if(!value||!audiences.includes(value.audience)||!text(value.title,100)||!text(value.message,500)||
    (value.audience==='single'?!id(value.recipient):value.recipient!==null))return null;
 return {...value,title:value.title.trim(),message:value.message.trim()};
}
function eligible(facts,uid){
 return facts?.uid===uid&&facts.active===true&&facts.announcementsAllowed===true&&!privacyRestricted(facts);
}
const publicNotice=row=>({title:row.title,message:row.message,createdAtMillis:row.createdAtMillis});
function validNotice(row){
 return /^([a-f0-9]{64})$/.test(row?.id??'')&&draft(Object.fromEntries(draftKeys.map(k=>[k,row[k]])))&&
  Number.isSafeInteger(row.createdAtMillis)&&row.createdAtMillis>=0;
}
async function readJson(request){
 if(request.headers.get('content-type')?.split(';')[0]!=='application/json'||!request.body)return null;
 const reader=request.body.getReader(),chunks=[];
 let size=0;
 try{
  for(;;){
   const {value,done}=await reader.read();
   if(done)break;
   size+=value.byteLength;
   if(size>4096){void reader.cancel().catch(()=>{});return null;}
   chunks.push(Buffer.from(value));
  }
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
 }catch{return null;}finally{reader.releaseLock();}
}

// The approved host supplies existing transaction, eligibility and audit ports.
// listVisibleCandidates must query only the caller's eligible audience partitions
// and merge in strict descending createdAt/id order, with a single page cursor.
export function createStagingAnnouncements({
 enabled=false,deliveryEnabled=false,env,adminAuth,ownerUid,resolveActiveRole,pageTokenSecret,repository,now=Date.now
}={}){
 if(enabled!==true)return ()=>fail(503,'SERVICE_UNAVAILABLE');
 const {projectId}=validateBackendConfig(env);
 const required=['transaction','readRecipient','listHistory','auditHistoryRead'];
 if(deliveryEnabled===true)required.push('listVisibleCandidates','readNotice','writeNotice','appendAudit','authorizeOwnerInTransaction');
 if(adminAuth?.app?.options?.projectId!==projectId||typeof adminAuth.verifyIdToken!=='function'||
    !id(ownerUid)||typeof resolveActiveRole!=='function'||
    typeof pageTokenSecret!=='string'||Buffer.byteLength(pageTokenSecret)<32||
    !required.every(key=>typeof repository?.[key]==='function'))throw Error('ANNOUNCEMENTS_CONFIG');
 const verifyIdToken=token=>adminAuth.verifyIdToken(token,true);
 const resolveOwner=uid=>uid===ownerUid?resolveActiveRole(uid):null;
 const confirmation=(uid,input,requestId)=>({actorUid:uid,operation:'notifications.confirm',query:digest([input,requestId]),pageSize:1});
 return async request=>{
  if(!(request instanceof Request))return fail(400,'BAD_REQUEST');
  const url=new URL(request.url),operation=routes.get(url.pathname);
  if(!operation)return fail(404,'NOT_FOUND');
  const mutation=operation==='notifications.preview'||operation==='notifications.publish';
  if(request.method!==(mutation?'POST':'GET'))return fail(405,'METHOD_NOT_ALLOWED');
  if((operation==='notifications.publish'||operation==='announcements.read')&&deliveryEnabled!==true)
   return fail(503,'DELIVERY_DISABLED');
  const authorization=request.headers.get('authorization');
  if(authorization?.length>8192||url.search.length>1024||mutation&&url.search)return fail(400,'BAD_REQUEST');
  const query=Object.create(null);
  for(const [key,value] of url.searchParams){
   if(Object.hasOwn(query,key))return fail(400,'INVALID_QUERY');
   query[key]=value;
  }
  try{
   if(operation==='notifications.history'){
    const result=await handleAdminRequest({request:{method:'GET',query,headers:{authorization}},operation,
     allowedOperations:[operation],verifyIdToken,resolveActiveRole:resolveOwner,pageTokenSecret,
     executeOperation:async ({actorUid,query,cursorPosition})=>{
      const {items,nextPosition}=await repository.listHistory({pageSize:query.pageSize,cursorPosition});
      if(!Array.isArray(items)||items.length>query.pageSize||items.some(row=>!validNotice(row)))throw Error('HISTORY');
      if(await repository.auditHistoryRead({actorUid,operation,rowCount:items.length})!==true)throw Error('AUDIT');
      return {items:items.map(row=>({...publicNotice(row),audience:row.audience})),nextPosition:nextPosition??null};
     }});
    return Response.json(result.body,{status:result.status,headers:result.headers});
   }
   if(operation==='announcements.read'){
    if(!authorization?.startsWith('Bearer '))return fail(401,'UNAUTHENTICATED');
    let uid;
    try{uid=(await verifyIdToken(authorization.slice(7)))?.uid;}catch{return fail(401,'INVALID_TOKEN');}
    if(!id(uid))return fail(401,'INVALID_TOKEN');
    const page=parseAdminListQuery(query,{allowedFilters:[]});
    if(!page.ok||page.value.q||page.value.pageSize>20)return fail(400,'INVALID_QUERY');
    return await repository.transaction(async tx=>{
     const facts=await repository.readRecipient(tx,uid);
     if(!eligible(facts,uid))return fail(403,'FORBIDDEN');
     const scopes=['all','single',...(facts.storeOwner===true?['stores']:[]),...(facts.serviceProvider===true?['providers']:[])];
     const context={actorUid:uid,operation,pageSize:page.value.pageSize,filters:{audiences:scopes.join(',')}};
     const cursor=page.value.pageToken?verifyAdminPageToken({token:page.value.pageToken,context,secret:pageTokenSecret,now:now()}):null;
     if(cursor&&!cursor.ok)return fail(400,'INVALID_PAGE_TOKEN');
     const {items,nextPosition}=await repository.listVisibleCandidates(tx,{uid,scopes,pageSize:page.value.pageSize,cursorPosition:cursor?.position});
     if(!Array.isArray(items)||items.length>page.value.pageSize||items.some(row=>!validNotice(row)||!scopes.includes(row.audience)||
        row.audience==='single'&&row.recipient!==uid)||new Set(items.map(row=>row.id)).size!==items.length)throw Error('VISIBLE_PAGE');
     return success({items:items.map(publicNotice),nextPageToken:nextPosition==null?null:
      createAdminPageToken({position:nextPosition,context,secret:pageTokenSecret,now:now()})});
    });
   }
   const auth=await authorizeAdminRequest({authorization,verifyIdToken,resolveActiveRole:resolveOwner,
    requiredOperation:operation,allowedOperations:[operation]});
   if(!auth.ok)return fail(auth.status,auth.code);
   const actorUid=auth.identity.uid,body=await readJson(request);
   const preview=operation==='notifications.preview';
   const input=preview?draft(body):draft(body?.draft);
   if(!input||!preview&&(!copyRecord(body,['draft','confirmation','requestId'])||!id(body.requestId)))
    return fail(400,'INVALID_INPUT');
   const requestId=preview?randomUUID():body.requestId;
   const context=confirmation(actorUid,input,requestId);
   if(!preview&&!verifyAdminPageToken({token:body.confirmation,context,secret:pageTokenSecret,now:now()}).ok)
    return fail(400,'INVALID_CONFIRMATION');
   return await repository.transaction(async tx=>{
    if(!preview&&await repository.authorizeOwnerInTransaction(tx,actorUid)!==true)return fail(403,'FORBIDDEN');
    if(input.audience==='single'&&!eligible(await repository.readRecipient(tx,input.recipient),input.recipient))
     return fail(403,'RECIPIENT_UNAVAILABLE');
    if(preview)return success({requestId,confirmation:createAdminPageToken({position:1,context,secret:pageTokenSecret,now:now(),ttlSeconds:300})});
    const noticeId=digest([actorUid,requestId]),fingerprint=digest(input);
    const prior=await repository.readNotice(tx,noticeId);
    if(prior)return prior.fingerprint===fingerprint?success({id:noticeId}):fail(409,'REQUEST_CONFLICT');
    // The two ports must stage writes on this same serializable transaction.
    const createdAtMillis=now();
    if(await repository.writeNotice(tx,{id:noticeId,...input,createdAtMillis,fingerprint})!==true||
       await repository.appendAudit(tx,{id:noticeId,actorUid,operation,audience:input.audience,createdAtMillis})!==true)
     throw Error('ATOMIC_ANNOUNCEMENT');
    return success({id:noticeId});
   });
  }catch{return fail(503,'SERVICE_UNAVAILABLE');}
 };
}

// Reuse the approved staging Firestore runtime and existing reader/audit ports.
// A reviewed collection name is mandatory. No automatic collection selection.
export function createStagingAnnouncementRepository({
 enabled=false,firestore,collectionName,readRecipient,authorizeOwnerInTransaction,
 stageAudit,auditHistoryRead
}={}){
 if(enabled!==true)return null;
 if(firestore?.projectId!=='oldx-staging'||firestore.databaseId!=='(default)'||
    !id(collectionName)||!['collection','runTransaction'].every(key=>typeof firestore[key]==='function')||
    ![readRecipient,authorizeOwnerInTransaction,stageAudit,auditHistoryRead].every(fn=>typeof fn==='function'))
  throw Error('ANNOUNCEMENT_REPOSITORY_CONFIG');
 const collection=firestore.collection(collectionName);
 const positionPattern=/^[0-9]{13}\|[0-9a-f]{64}$/;
 const order=(ms,key)=>String(9999999999999-ms).padStart(13,'0')+'|'+key;
 const partition=(audience,uid)=>audience==='single'?'single:'+digest(uid):audience;
 function checkPage(pageSize,cursorPosition,max){
  if(!Number.isInteger(pageSize)||pageSize<1||pageSize>max||
     cursorPosition!=null&&(typeof cursorPosition!=='string'||!positionPattern.test(cursorPosition)))throw Error('INVALID_PAGE');
 }
 function decode(snapshot,prefix){
  const row=snapshot.data();
  if(!validNotice(row)||row.id!==snapshot.id||row.createdAtMillis>9999999999999||
     row.position!==order(row.createdAtMillis,row.id)||
     row.partitionKey!==partition(row.audience,row.recipient)+'|'+row.position||
     prefix!==undefined&&!row.partitionKey.startsWith(prefix))throw Error('INVALID_NOTICE');
  return row;
 }
 function page(rows,limit){
  const items=rows.slice(0,limit);
  return {items,nextPosition:rows.length>limit?items.at(-1).position:null};
 }
 return Object.freeze({
  transaction:work=>firestore.runTransaction(work,{maxAttempts:3}),
  readRecipient,authorizeOwnerInTransaction,auditHistoryRead,
  async readNotice(tx,key){
   const doc=await tx.get(collection.doc(key));
   return doc.exists?decode(doc):null;
  },
  writeNotice(tx,row){
   if(!validNotice(row)||row.createdAtMillis>9999999999999)throw Error('INVALID_NOTICE');
   const position=order(row.createdAtMillis,row.id);
   tx.create(collection.doc(row.id),{...row,position,partitionKey:partition(row.audience,row.recipient)+'|'+position});
   return true;
  },
  appendAudit:stageAudit,
  async listHistory({pageSize,cursorPosition}){
   checkPage(pageSize,cursorPosition,50);
   let query=collection.orderBy('position');
   if(cursorPosition)query=query.startAfter(cursorPosition);
   const result=await query.limit(pageSize+1).get();
   return page(result.docs.map(doc=>decode(doc)),pageSize);
  },
  async listVisibleCandidates(tx,{uid,scopes,pageSize,cursorPosition}){
   checkPage(pageSize,cursorPosition,20);
   if(!id(uid)||!Array.isArray(scopes)||new Set(scopes).size!==scopes.length||
      scopes.some(scope=>!audiences.includes(scope)))throw Error('INVALID_SCOPE');
   const groups=await Promise.all(scopes.map(async scope=>{
    const prefix=partition(scope,uid)+'|';
    let query=collection.where('partitionKey','>=',prefix)
     .where('partitionKey','<=',prefix+'\uf8ff').orderBy('partitionKey');
    if(cursorPosition)query=query.startAfter(prefix+cursorPosition);
    const result=await tx.get(query.limit(pageSize+1));
    return result.docs.map(doc=>decode(doc,prefix));
   }));
   const rows=groups.flat().sort((a,b)=>a.position<b.position?-1:a.position>b.position?1:0);
   return page(rows,pageSize);
  }
 });
}
