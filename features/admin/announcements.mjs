import {createAdminApiClient} from './admin-api-client.mjs';
import {createProviderFirebaseSessionPorts} from '../service-providers/firebase-session-ports.mjs';

const labels={all:'All eligible users',stores:'Store owners',providers:'Service providers',single:'One verified recipient'};

export function mountAdminAnnouncements({root=document,enabled=false,auth,fetchImpl}={}){
 const form=root.getElementById('notificationComposer');
 const modal=root.getElementById('notificationPreview');
 const status=root.getElementById('notificationStatus');
 const history=root.getElementById('notificationHistory');
 const historyStatus=root.getElementById('notificationHistoryStatus');
 const next=root.getElementById('notificationHistoryNext');
 const {audience,recipient,title,message}=form.elements;
 const canConnect=enabled===true&&auth?.app?.options?.projectId==='oldx-staging';
 let session,ports,previewRequest,historyRequest,cursor;
 const client=canConnect?createAdminApiClient({fetchImpl,getIdToken:async()=>(await ports.getMediaToken(session)).token}):null;
 function clearPreview(){
  previewRequest?.abort();
  previewRequest=null;
  if(modal.open)modal.close();
  for(const id of ['notificationPreviewAudience','notificationPreviewTitle','notificationPreviewMessage'])
   root.getElementById(id).textContent='';
 }
 function update(){
  clearPreview();
  const single=audience.value==='single';
  recipient.disabled=!single;
  recipient.required=single;
  if(!single)recipient.value='';
  root.getElementById('notificationRecipientWrap').hidden=!single;
  root.getElementById('notificationTitleCount').textContent=title.value.length+'/100';
  root.getElementById('notificationMessageCount').textContent=message.value.length+'/500';
  status.textContent='Delivery is disabled.';
 }
 form.addEventListener('input',update);
 form.addEventListener('reset',()=>queueMicrotask(update));
 modal.addEventListener('close',()=>{if(!modal.open)clearPreview();});
 form.addEventListener('submit',async event=>{
  event.preventDefault();
  clearPreview();
  const input={audience:audience.value,recipient:recipient.disabled?null:recipient.value.trim(),
   title:title.value.trim(),message:message.value.trim()};
  if(!Object.hasOwn(labels,input.audience)||!input.title||!input.message){
   status.textContent='Enter a title and message.';
   return;
  }
  if(input.audience==='single'){
   if(!session||!client||!/^[A-Za-z0-9_-]{1,128}$/.test(input.recipient??'')){
    status.textContent='A verified recipient is required.';
    return;
   }
   const request=new AbortController();
   previewRequest=request;
   try{
    const result=await client.request('notifications.preview',input,{signal:request.signal});
    if(typeof result.requestId!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(result.requestId)||
       typeof result.confirmation!=='string'||result.confirmation.length>512||
       !/^[-\w]+\.[-\w]+$/.test(result.confirmation))throw Error('Invalid recipient preview');
   }
   catch{if(previewRequest===request)status.textContent='Recipient verification unavailable.';return;}
   if(previewRequest!==request)return;
  }
  root.getElementById('notificationPreviewAudience').textContent=labels[input.audience];
  root.getElementById('notificationPreviewTitle').textContent=input.title;
  root.getElementById('notificationPreviewMessage').textContent=input.message;
  modal.showModal();
 });
 function clearHistory(){
  historyRequest?.abort();
  historyRequest=null;
  history.replaceChildren();
  next.hidden=true;
  cursor=null;
  historyStatus.textContent='Send history unavailable.';
 }
 async function load(pageToken){
  clearHistory();
  if(!session)return;
  const request=new AbortController();
  historyRequest=request;
  try{
   const result=await client.request('notifications.history',{pageSize:20,pageToken},{signal:request.signal});
   if(historyRequest!==request)return;
   if(!Array.isArray(result.items)||result.items.length>20||result.nextPageToken!=null&&
      (result.nextPageToken===pageToken||!/^[-\w]+\.[-\w]+$/.test(result.nextPageToken)||result.nextPageToken.length>512))
    throw Error('Invalid history');
   const rows=result.items.map(row=>{
    if(typeof row?.title!=='string'||row.title.length>100||!Object.hasOwn(labels,row.audience)||
       !Number.isSafeInteger(row.createdAtMillis)||row.createdAtMillis<0||row.createdAtMillis>8640000000000000)
     throw Error('Invalid history');
    const li=root.createElement('li'),heading=root.createElement('strong');
    heading.textContent=row.title;
    li.append(heading,root.createTextNode(' · '+labels[row.audience]+' · '+new Date(row.createdAtMillis).toLocaleString()));
    return li;
   });
   history.replaceChildren(...rows);
   historyStatus.textContent=rows.length?'Sent announcements':'No sent announcements.';
   cursor=result.nextPageToken??null;
   next.hidden=!cursor;
  }catch{if(historyRequest===request)clearHistory();}
 }
 if(client){
  ports=createProviderFirebaseSessionPorts({enabled:true,auth,sendCommand:()=>{},onSession:value=>{
   session=value;
   form.reset();
   clearPreview();
   clearHistory();
   if(value)queueMicrotask(()=>{if(session===value)load();});
  }});
  next.addEventListener('click',()=>{if(cursor)load(cursor);});
  root.defaultView.addEventListener('focus',event=>{if(event.target===root.defaultView)load();});
  root.defaultView.addEventListener('pagehide',()=>{form.reset();clearPreview();clearHistory();});
  root.defaultView.addEventListener('pageshow',event=>{if(event.persisted)load();});
 }
 update();
 root.getElementById('notificationFields').disabled=false;
}
