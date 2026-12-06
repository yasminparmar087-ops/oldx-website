import {createBoundedRead} from '../shared/bounded-read.mjs';

const states=new Set(['received','processing','waitingReview','blocked','completed','failedRetryable']);
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(value);
function statusRow(value){
 return value&&Object.keys(value).sort().join(',')==='requestId,status,type'&&
  typeof value.requestId==='string'&&/^[a-f0-9]{64}$/.test(value.requestId)&&
  ['export','deletion'].includes(value.type)&&states.has(value.status)?value:null;
}

// Opt-in UI for status and intake only. The host owns transport and reauthentication.
export function mountAccountDataRequests({root=document,enabled=false,execute,reauthenticate,
 translate=key=>key,makeRequestId=()=>globalThis.crypto.randomUUID()}={}){
 const panel=root.getElementById('accountDataRequests');
 if(enabled!==true||!panel||typeof execute!=='function'||typeof reauthenticate!=='function')return null;
 const view=root.defaultView,find=selector=>panel.querySelector(selector);
 const controls=find('[data-request-controls]'),status=find('[data-request-status]'),list=find('ul');
 const retry=find('[data-request-retry]'),next=find('[data-request-next]'),refresh=find('[data-request-refresh]');
 const buttons=[...panel.querySelectorAll('[data-request-type]')],listeners=[];
 let session=null,pending=null,cursor=null,commandBusy=false,listBusy=false,outcomeUnknown=false;
 function listen(node,type,handler){
  node.addEventListener(type,handler);listeners.push(()=>node.removeEventListener(type,handler));
 }
 function render(){
  controls.hidden=!session;
  for(const button of buttons)button.disabled=commandBusy||!!pending;
  retry.hidden=!pending||commandBusy;next.hidden=!cursor;next.disabled=listBusy||commandBusy;
  refresh.disabled=listBusy||commandBusy;
 }
 function notice(key){
  status.dataset.i18n='account.requests.'+key;status.textContent=translate(status.dataset.i18n);
 }
 const directory=createBoundedRead({
  read:(query,context)=>execute('list',query,{...context,session}),
  project:response=>{
   const body=response?.body;
   if(response?.status!==200||body?.ok!==true||!Array.isArray(body.items)||body.items.length>20||
      body.nextCursor!==null&&(typeof body.nextCursor!=='string'||!body.nextCursor||body.nextCursor.length>1024))return null;
   const items=body.items.map(statusRow);
   return items.every(Boolean)?{items,nextCursor:body.nextCursor}:null;
  },
  onChange(state){
   listBusy=state.status==='loading';cursor=null;list.replaceChildren();
   if(state.status==='ready'){
    cursor=state.snapshot.nextCursor;
    for(const row of state.snapshot.items){
     const item=root.createElement('li'),type=root.createElement('span'),label=root.createElement('span');
     type.dataset.i18n='account.requests.'+row.type;label.dataset.i18n='account.requests.'+row.status;
     type.textContent=translate(type.dataset.i18n);label.textContent=translate(label.dataset.i18n);
     item.append(type,' — ',label);list.append(item);
    }
    if(!pending)notice(state.snapshot.items.length?'listed':'empty');
   }else if(session&&!pending&&state.status!=='idle')notice(listBusy?'loading':'unavailable');
   render();
  }
 });
 const create=createBoundedRead({
  read:async(input,context)=>{
   const scope=session;
   let fresh=false;
   try{fresh=await reauthenticate(input.type,{...context,session:scope})===true;}catch{/* No request was sent. */}
   if(!fresh)
    return {status:403,body:{ok:false,error:{code:'STEP_UP_REQUIRED'}}};
   if(context.signal.aborted||scope!==session)throw new Error('Cancelled request');
   return execute('create',input,{...context,session:scope});
  },
  project:(response,input)=>{
   const row=statusRow(response?.body?.request),code=response?.body?.error?.code;
   if(response?.status===202&&response.body.ok===true&&row?.type===input.type)return {row};
   if(['STEP_UP_REQUIRED','REQUEST_PENDING','RATE_LIMITED','AUTH_REQUIRED','VALIDATION_FAILED','IDEMPOTENCY_CONFLICT']
      .includes(code))return {code};
   return null;
  },
  onChange(state){
   commandBusy=state.status==='loading';render();
   if(state.status==='idle')return;
   if(commandBusy){notice('loading');return;}
   const result=state.snapshot;
   if(result?.row){pending=null;notice(result.row.status);}
   else if(result?.code==='REQUEST_PENDING'){pending=null;notice('pending');}
   else if(result?.code==='STEP_UP_REQUIRED')notice('stepUp');
   else if(result?.code){
    if(!outcomeUnknown)pending=null;
    notice(outcomeUnknown?'unknown':'unavailable');
   }else{
    outcomeUnknown=true;
    notice('unknown');
   }
   render();
  }
 });
 function loadPage(after=null){if(session&&!listBusy&&!commandBusy)return directory.load({pageSize:20,cursor:after});}
 for(const button of buttons)listen(button,'click',()=>{
  if(!session||pending||commandBusy)return;
  if(button.dataset.requestType==='deletion'&&!view.confirm(translate('account.requests.confirmDeletion')))return;
  let key;try{key=makeRequestId();}catch{}
  if(typeof key!=='string'||!/^[A-Za-z0-9_-]{16,128}$/.test(key)){notice('unavailable');return;}
  outcomeUnknown=false;
  pending={type:button.dataset.requestType,idempotencyKey:key};
  directory.clear();
  create.load(pending);
 });
 listen(retry,'click',()=>{if(session&&pending&&!commandBusy)create.load(pending);});
 listen(refresh,'click',()=>loadPage());
 listen(next,'click',()=>loadPage(cursor));
 function clear(){
  session=null;pending=null;outcomeUnknown=false;create.clear();directory.clear();notice('unavailable');render();
 }
 listen(view,'pagehide',clear);
 clear();
 return Object.freeze({changeScope:clear,setSession(value){
  clear();session=value&&id(value.uid)&&id(value.sessionId)?{uid:value.uid,sessionId:value.sessionId}:null;
  if(session)notice('ready');
  render();
 },destroy(){clear();listeners.forEach(remove=>remove());}});
}
