import {createBoundedRead} from '../shared/bounded-read.mjs';

export function createAnnouncementTransport({fetchRequest=globalThis.fetch}={}){
 return async (_operation,{pageToken},{credential,signal})=>{
  const query=new URLSearchParams({pageSize:'20'});
  if(pageToken)query.set('pageToken',pageToken);
  const response=await fetchRequest('/api/v1/me/announcements?'+query,{
   headers:{Authorization:'Bearer '+credential,Accept:'application/json'},
   credentials:'same-origin',cache:'no-store',redirect:'error',signal
  });
  return {status:response.status,body:await response.json()};
 };
}

export function mountInAppAnnouncements({root,port,translate=k=>k}){
 if(port?.enabled!==true)return null;
 const bell=root.getElementById('marketAnnouncementsBell'),dialog=root.getElementById('marketAnnouncements');
 if(!bell||!dialog)return null;
 const list=root.getElementById('marketAnnouncementsItems'),status=root.getElementById('marketAnnouncementsStatus');
 const next=root.getElementById('marketAnnouncementsNext');
 let session,cursor;
 const reader=createBoundedRead({
  read:(input,{signal})=>port.loadPage(input,{session,signal}),
  project(result,input){
   const page=result?.status===200&&result.body?.ok===true?result.body.data:null;
   if(!Array.isArray(page?.items)||page.items.length>20||page.nextPageToken!=null&&
      (typeof page.nextPageToken!=='string'||page.nextPageToken.length>512||page.nextPageToken===input.pageToken||
       !/^[\w-]+\.[\w-]+$/.test(page.nextPageToken)))return null;
   if(page.items.some(row=>typeof row?.title!=='string'||row.title.length>100||
    typeof row.message!=='string'||row.message.length>500))return null;
   return page;
  },
  onChange({status:state,snapshot}){
   list.replaceChildren();
   cursor=snapshot?.nextPageToken??null;
   next.hidden=!cursor;
   status.textContent=state==='loading'?translate('market.product.loading'):
    state==='ready'?(snapshot.items.length?'':translate('market.announcements.empty')):
    state==='idle'?'':translate('market.product.unavailable');
   for(const notice of snapshot?.items??[]){
    const item=root.createElement('li'),title=root.createElement('strong'),message=root.createElement('p');
    title.textContent=notice.title;
    message.textContent=notice.message;
    message.className='whitespace-pre-wrap break-words';
    item.append(title,message);
    list.append(item);
   }
  }
 });
 const load=()=>reader.load({pageToken:cursor??null});
 const open=()=>{if(session&&!dialog.open){dialog.showModal();load();}};
 const close=()=>{reader.clear();if(dialog.open)dialog.close();};
 const view=root.defaultView;
 bell.addEventListener('click',open);
 next.addEventListener('click',load);
 dialog.addEventListener('close',close);
 view.addEventListener('pagehide',close);
 view.addEventListener('offline',close);
 return Object.freeze({
  changeScope(){session=null;close();bell.hidden=true;},
  setSession(value){session=value;close();bell.hidden=!session;},
  destroy(){
   close();
   bell.hidden=true;
   bell.removeEventListener('click',open);
   next.removeEventListener('click',load);
   dialog.removeEventListener('close',close);
   view.removeEventListener('pagehide',close);
   view.removeEventListener('offline',close);
  }
 });
}
