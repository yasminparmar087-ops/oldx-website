import {createAdminReadExecutor} from './admin-read-executor.mjs';
import {validateBackendConfig} from './config-guard.mjs';
import {handleAdminRequest} from './http-handler.mjs';

const routes=Object.freeze({
 '/api/admin/users':'users.list',
 '/api/admin/products':'products.list',
 '/api/admin/stores':'stores.list',
 '/api/admin/providers':'providers.list'
});
const fields=Object.freeze({
 'users.list':['displayName','status'],
 'products.list':['title','category','finalPriceStr'],
 'stores.list':['shopName'],
 'providers.list':['displayName']
});
function fail(status,code){
 return Response.json({ok:false,error:{code}},{status,headers:{
  'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Vary':'Authorization'
 }});
}

// Approved host composition supplies existing staging SDK instances, reviewed
// directory operations, active server roles and the private cursor secret.
export function createStagingAdminDirectory({enabled=false,env,adminAuth,firestore,Timestamp,
 documentIdField,resolveActiveRole,pageTokenSecret,privacyV1,enabledOperations=[]}={}){
 if(enabled!==true)return ()=>fail(503,'SERVICE_UNAVAILABLE');
 const {projectId}=validateBackendConfig(env);
 if(adminAuth?.app?.options?.projectId!==projectId||firestore?.projectId!==projectId||
    firestore.databaseId!=='(default)'||
    typeof adminAuth.verifyIdToken!=='function'||typeof resolveActiveRole!=='function'||
    typeof pageTokenSecret!=='string'||Buffer.byteLength(pageTokenSecret,'utf8')<32||
    !Array.isArray(enabledOperations)||!enabledOperations.length||
    enabledOperations.some(operation=>!Object.hasOwn(fields,operation)))throw Error('ADMIN_DIRECTORY_CONFIG');
 const operations=[...enabledOperations];
 const privatePolicy=privacyV1?.enabled===true?privacyV1:null;
 if(!privatePolicy&&operations.some(op=>['stores.list','providers.list'].includes(op))||
    privatePolicy&&(!/^[A-Za-z0-9_-]{1,128}$/.test(privatePolicy.ownerUid??'')||
     typeof privatePolicy.auditDirectoryRead!=='function'||operations.includes('providers.list')&&
     typeof privatePolicy.listReviewedProviders!=='function'))throw Error('ADMIN_DIRECTORY_PRIVACY_CONFIG');
 const list=createAdminReadExecutor({firestore,Timestamp,documentIdField,
  enabledOperations:operations.filter(op=>op!=='providers.list')});
 async function executeOperation(context){
  const {items,nextPosition}=await (context.operation==='providers.list'?
   privatePolicy.listReviewedProviders({pageSize:context.query.pageSize,cursorPosition:context.cursorPosition??null}):list(context));
  if(!Array.isArray(items)||items.length>context.query.pageSize)throw Error('ADMIN_DIRECTORY_PAGE');
  const projected=items.map(item=>Object.fromEntries(fields[context.operation]
   .flatMap(field=>{
    const value=Object.getOwnPropertyDescriptor(item??{},field)?.value;
    return typeof value==='string'&&value.length<=2048?[[field,value]]:[];
   })));
  if(privatePolicy&&await privatePolicy.auditDirectoryRead({actorUid:context.actorUid,
     operation:context.operation,rowCount:projected.length})!==true)throw Error('ADMIN_DIRECTORY_AUDIT');
  return {items:projected,nextPosition};
 }
 const role=privatePolicy?uid=>uid===privatePolicy.ownerUid?resolveActiveRole(uid):null:resolveActiveRole;
 return async function directory(request){
  if(!(request instanceof Request))return fail(400,'BAD_REQUEST');
  const url=new URL(request.url);
  const operation=Object.hasOwn(routes,url.pathname)?routes[url.pathname]:null;
  if(!operation||!operations.includes(operation))return fail(404,'NOT_FOUND');
  if(request.method!=='GET')return fail(405,'METHOD_NOT_ALLOWED');
  const authorization=request.headers.get('authorization');
  if(url.search.length>1024||authorization?.length>8192)return fail(400,'BAD_REQUEST');
  const query=Object.create(null);
  for(const [key,value] of url.searchParams){
   if(Object.hasOwn(query,key))return fail(400,'INVALID_QUERY');
   query[key]=value;
  }
  const result=await handleAdminRequest({
   request:{method:'GET',headers:{authorization},query},
   operation,allowedOperations:operations,verifyIdToken:token=>adminAuth.verifyIdToken(token,true),
   resolveActiveRole:role,executeOperation,pageTokenSecret
  });
  return Response.json(result.body,{status:result.status,headers:result.headers});
 };
}
