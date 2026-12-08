import {createBoundedRead} from '../shared/bounded-read.mjs';
import {unwrap} from './read-acknowledgement.mjs';
import {createUnifiedInbox} from './unified-inbox.mjs';
import {loadTranslator} from '../i18n/i18n.mjs';
const mounts=new WeakMap();
// Mounts the existing Inbox nodes only; never installs itself or changes design.
export function mountUnifiedInbox({root=document,enabled=false,translate=k=>k,openConversation,readRetainedHistory,...options}={}){
 mounts.get(root)?.destroy();if(enabled!==true)return Object.freeze({destroy(){}});
 const list=root.getElementById('inboxConversationsList'),next=root.getElementById('productInboxNext'),badge=root.getElementById('inboxBadgeCount'),view=root.defaultView;if(!list||!next)throw Error('Inbox nodes unavailable');
 const oldMode=root.documentElement.dataset.oldxUnifiedInbox;root.documentElement.dataset.oldxUnifiedInbox='true';root.dispatchEvent(new view.CustomEvent('oldx:unified-inbox-mode',{detail:{enabled:true}}));
 const listeners=[];const listen=(node,type,fn)=>{node?.addEventListener(type,fn,true);listeners.push(()=>node?.removeEventListener(type,fn,true));};let alive=true,last=null,selection=null,historyState=null,localeRevision=0;
 function renderHistory(state){
  if(!alive||!selection)return;
  historyState=state;
  list.replaceChildren();
  list.setAttribute('aria-busy',String(state.status==='loading'));
  next.hidden=!state.snapshot?.hasMore;
  next.disabled=state.status==='loading';
  const back=root.createElement('button');
  back.type='button';
  back.className='min-h-11 px-3';
  back.textContent=translate('market.product.chatBack');
  back.addEventListener('click',()=>closeHistory(true));
  const heading=root.createElement('h3');
  heading.textContent=translate('market.inbox.retained');
  list.append(back,heading);
  if(state.status!=='ready'||state.snapshot.messages.length===0){
   const status=root.createElement('p');
   status.setAttribute('role','status');
   status.textContent=translate(state.status==='ready'?'market.inbox.retainedEmpty':
    state.status==='loading'?'market.product.loading':'market.product.unavailable');
   list.append(status);
  }
  for(const message of state.snapshot?.messages??[]){
   const line=root.createElement('p');
   line.className='whitespace-pre-wrap break-words';
   const author=root.createElement('strong');
   author.textContent=translate('market.inbox.'+(message.displayName?'deletedUser':message.sender));
   line.append(author,root.createElement('br'),root.createTextNode(message.text));
   list.append(line);
  }
 }
 const history=typeof readRetainedHistory==='function'?createBoundedRead({
  read:readRetainedHistory,
  project(response,input){
   if(response?.status!==200)return null;
   const page=unwrap(response),through=Math.min(input.expectedRevision,input.afterSequence+input.limit);
   if(page?.ok!==true||page.throughSequence!==through||page.hasMore!==(through<input.expectedRevision)||
      !Array.isArray(page.messages)||page.messages.length>input.limit)return null;
   let previous=input.afterSequence;
   const messages=[];
   for(const row of page.messages){
    if(!row||!Number.isSafeInteger(row.sequence)||row.sequence<=previous||row.sequence>through||
       !['self','peer'].includes(row.sender)||typeof row.text!=='string'||row.text.length>2000||
       row.displayName!==undefined&&(row.sender!=='peer'||row.displayName!=='Deleted User'))return null;
    messages.push({sender:row.sender,text:row.text,displayName:row.displayName});
    previous=row.sequence;
   }
   return {through,hasMore:page.hasMore,messages};
  },
  onChange:renderHistory
 }):null;
 function closeHistory(restoreFocus=false){
  if(!selection)return;
  const {kind,threadId}=selection;
  selection=null;
  historyState=null;
  history.clear();
  if(last)render(last);
  if(restoreFocus)Array.from(list.querySelectorAll('[data-thread-id]')).find(button=>
   button.dataset.threadId===threadId&&button.dataset.conversationKind===kind)?.focus();
 }
 function loadHistory(afterSequence){
  return history.load({...selection,afterSequence,limit:20});
 }
 function render(state){if(!alive)return;last=state;if(selection)return;list.replaceChildren();list.setAttribute('aria-busy',String(state.status==='loading'));next.hidden=!state.next;next.disabled=state.status==='loading';next.textContent=translate('market.product.next');
  if(badge){badge.textContent=state.totalUnread===null?(state.authenticated?'?':''):String(state.totalUnread);badge.style.display=state.totalUnread>0||state.totalUnread===null&&state.authenticated?'block':'none';badge.title=state.totalUnread===null&&state.authenticated?translate('market.product.unavailable'):'';}
  if(state.status!=='ready'){
   const p=root.createElement('p');p.setAttribute('role','status');p.textContent=translate('market.product.'+(['loading','unavailable','offline'].includes(state.status)?state.status:'idle'));list.append(p);
   if(state.status==='unavailable'&&state.authenticated){
    const retry=root.createElement('button');
    retry.type='button';retry.dataset.inboxRetry='';retry.textContent=translate('market.inbox.reload');
    retry.className='min-h-11 px-3';
    retry.addEventListener('click',()=>{if(alive&&last===state)model.refresh();});
    list.append(retry);
   }
   return;
  }
  if(!state.items.length){
   const empty=root.createElement('p');empty.setAttribute('role','status');
   empty.textContent=translate('market.inbox.empty');list.append(empty);
  }
  for(const row of state.items){const button=root.createElement('button');button.type='button';button.className='w-full text-left p-4 rounded-2xl bg-white dark:bg-gray-800 shadow-sm';button.style.overflowWrap='anywhere';button.dataset.conversationKind=row.kind;button.dataset.threadId=row.threadId;const heading=root.createElement('strong'),preview=root.createElement('p'),unread=root.createElement('span');heading.textContent=row.retained?translate('market.inbox.retained'):row.title;button.disabled=row.retained===true&&!history;preview.textContent=row.preview;unread.textContent=String(row.unreadCount);button.append(heading,preview,unread);button.addEventListener('click',()=>{if(!alive||selection||last!==state)return;
   if(row.retained===true){
    if(!history)return;
    selection={kind:row.kind,threadId:row.threadId,expectedRevision:row.lastSequence};
    loadHistory(0);
    list.querySelector('button')?.focus();
   }else openConversation?.({kind:row.kind,threadId:row.threadId,providerId:row.providerId});});list.append(button);}
 }
 const model=createUnifiedInbox({...options,enabled,onChange:render});listen(next,'click',event=>{event.preventDefault();event.stopImmediatePropagation();if(!selection)model.next();
  else if(historyState?.snapshot?.hasMore)loadHistory(historyState.snapshot.through);
 });listen(root,'oldx:trusted-inbox-closed',()=>closeHistory());listen(view,'pagehide',()=>{closeHistory();model.clear();});listen(view,'offline',()=>{closeHistory();model.setOnline(false);});listen(view,'online',()=>model.setOnline(true));listen(view,'focus',event=>{if(event.target===view)model.refresh();});listen(root,'oldx:chat-read-state-changed',()=>model.refreshAfterRead());listen(view,'pageshow',event=>{if(event.persisted)model.refresh();});listen(root,'visibilitychange',()=>{if(root.visibilityState!=='hidden')model.refresh();});
 const api=Object.freeze({model,setSession(value){closeHistory();model.setSession(value);return value?model.refresh():Promise.resolve();},open(){return model.refresh();},setTranslator(value){translate=value;if(selection&&historyState)renderHistory(historyState);else if(last)render(last);},destroy(){closeHistory();alive=false;listeners.forEach(fn=>fn());model.clear();list.replaceChildren();next.hidden=true;if(badge){badge.textContent='';badge.style.display='none';}if(oldMode===undefined)delete root.documentElement.dataset.oldxUnifiedInbox;else root.documentElement.dataset.oldxUnifiedInbox=oldMode;root.dispatchEvent(new view.CustomEvent('oldx:unified-inbox-mode',{detail:{enabled:oldMode==='true'}}));mounts.delete(root);}});
 listen(root,'oldx:locale-changed',async event=>{
  const version=++localeRevision,catalog=await loadTranslator(event.detail?.locale);
  if(alive&&version===localeRevision)api.setTranslator(key=>catalog.t(key));
 });
 mounts.set(root,api);render(model.snapshot());return api;
}
