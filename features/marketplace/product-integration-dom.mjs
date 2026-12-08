import {bindPublicDirections,mountLocationConsent} from './public-directions.mjs';
import {mountMessageActions} from '../chat/message-actions.mjs';
import {mountMandatoryPhotos} from '../media/mandatory-photos-dom.mjs';
import {mountApprovedPhotoView} from '../media/approved-photo-view.mjs';
import {parseProductRoute,productRoute} from './product-route.mjs';
import {loadTranslator} from '../i18n/i18n.mjs';
import {applyCatalog} from '../i18n/dom.mjs';
import {createProductIntegration} from './product-integration.mjs';
import {STORE_CATEGORY_IDS} from '../stores/store-catalogue.mjs';
const bindings=new WeakMap();
// Explicit existing-page mount only. There is no automatic activation, endpoint,
// token storage, SDK import or claim of live submission. Native hosts inject ports.
export async function readExistingProductForm({root=document,getCategory,readPhotoReferences,readLocationConsent,owner=null}={}){
 const value=id=>root.getElementById(id)?.value??'';
 if(typeof getCategory!=='function'||typeof readPhotoReferences!=='function')throw new Error('Inactive form ports');
 const profile={title:value('adTitle'),description:value('adDesc'),category:getCategory(),locationLabel:[value('adDistrict'),value('adState')].filter(Boolean).join(', '),basePrice:Number(value('adPrice')),isSold:owner?.isSold??false,storeId:owner?.storeId??null};
 const consent=readLocationConsent?.();
 return {...profile,...(consent===undefined?{}:{locationConsent:structuredClone(consent)}),
  photos:await readPhotoReferences()};
}
export function mountProductIntegration({root=document,enabled=false,ports,readProfile,translate=key=>key,managedRoutes=false,media,...options}={}){
 bindings.get(root)?.destroy();if(enabled!==true)return Object.freeze({destroy(){}});
 const $=id=>root.getElementById(id),listeners=[],saved=[],view=root.defaultView;const oldStyle=root.body.dataset.oldxProduct;root.body.dataset.oldxProduct='true';saved.push(()=>{if(oldStyle===undefined)delete root.body.dataset.oldxProduct;else root.body.dataset.oldxProduct=oldStyle;});let model,enquiryMode=false,localeRevision=0,formRevision=0,formSaveRevision=null,loadedPhotos=[],sessionScope=null,photoSession=null,recoveringRevision=null,exiting=false;
 const readPublicLocation=options.readPublicLocation??(options.publicLocationEnabled===true&&typeof ports?.detail==='function'
  ?async(scope,context)=>(await ports.detail(scope,context))?.location:null);
 const directionsAnchor=$('detailNavigateBtn');
 if(directionsAnchor&&typeof readPublicLocation==='function'){
  const markup=[...directionsAnchor.childNodes],attributes=['href','target','rel','hidden','role','tabindex'].map(name=>[name,directionsAnchor.getAttribute(name)]);
  saved.push(()=>{directionsAnchor.replaceChildren(...markup);for(const [name,value] of attributes){
   if(value===null)directionsAnchor.removeAttribute(name);else directionsAnchor.setAttribute(name,value);
  }});
 }
 const directions=bindPublicDirections({anchor:directionsAnchor,kind:'product',
  readPublicLocation,translate,revalidateOnClick:options.publicLocationEnabled===true});
 const map=$('detailMiniMap'),distance=$('detailDistanceBadge')?.parentElement;
 for(const node of [map,distance].filter(Boolean)){
  const hidden=node.hidden;saved.push(()=>{node.hidden=hidden;});node.hidden=true;
 }
 for(const id of ['chatSellerPhoto','chatOnlineDot','chatUserStatus']){
  const node=$(id);
  if(node){const hidden=node.hidden;saved.push(()=>{node.hidden=hidden;});node.hidden=true;}
 }
 const chatHeading=$('chatSellerName');
 if(chatHeading){
  const previous=chatHeading.textContent;
  saved.push(()=>{chatHeading.textContent=previous;delete chatHeading.dataset.i18n;});
 }
 const locationConsent=mountLocationConsent({container:$('productIntegrationPanel'),kind:'product',
  choices:options.approvedLocationChoices,translate});
 function restoreConsent(value){
  locationConsent?.restore(value);
  options.restoreLocationConsent?.(value);
 }
 const mediaInput=$('adImages');
 const ownedWorkflow=media?.enabled===true&&!options.photoWorkflow&&mediaInput
  ?mountMandatoryPhotos({root,enabled:true,kind:'product',container:mediaInput.parentElement,input:mediaInput,mediaClient:media.mediaClient,translate}):null;
 const ownedPhotoView=media?.enabled===true&&!options.publicPhotoView
  ?mountApprovedPhotoView({root,enabled:true,container:$('detailTitle')?.parentElement,readManifest:media.readManifest,readBytes:media.readBytes,translate}):null;
 const photoWorkflow=options.photoWorkflow??ownedWorkflow,publicPhotoView=options.publicPhotoView??ownedPhotoView;
 const recentSection=$('recentlyViewedSection'),recentGrid=$('recentlyViewedGrid');
 const recentIds=[];
 let category='';
 if(recentSection&&recentGrid){
  recentGrid.replaceChildren();
  recentSection.style.display='none';
  saved.push(()=>{recentGrid.replaceChildren();recentSection.style.display='none';});
 }
 const listen=(node,type,fn,options)=>{node?.addEventListener(type,fn,options);listeners.push(()=>node?.removeEventListener(type,fn,options));};
 function text(id,key){const n=$(id);if(n){n.dataset.i18n=key;n.textContent=translate(key);n.dispatchEvent(new view.Event('oldx:translate-ui',{bubbles:true}));}}
 function show(id){for(const v of ['homeView','sellWizardPage','productDetailView','fullChatPage','storePage','profilePage','productSkeletonSlide','fullEditPage'])if($(v))$(v).style.display=v===id?(id==='fullChatPage'?'flex':'block'):'none';}
 function resetForm(){restoreConsent(null);for(const id of ['adTitle','adDesc','adPrice','adPhone','adImages'])if($(id))$(id).value='';if($('aiImagePreviewContainer')){$('aiImagePreviewContainer').replaceChildren();$('aiImagePreviewContainer').style.display='none';}}
 function concealPrivate(){
  if(enquiryMode||['sell','owner','thread'].includes(parseProductRoute(view.location.hash)?.page))show('homeView');
  enquiryMode=false;
 }
 function changeScope(){formRevision++;concealPrivate();model.changeScope();}
 function resetPrivate(){if($('fullChatMessages'))$('fullChatMessages').replaceChildren();if($('fullChatInput'))$('fullChatInput').value='';}
 const productOwnsInbox=()=>root.documentElement.dataset.oldxUnifiedInbox!=='true';
 function renderProducts(state){
  const grid=$('productGrid'),locale=root.documentElement.lang||'en';
  const money=new Intl.NumberFormat(locale,{style:'currency',currency:'INR',maximumFractionDigits:2});
  function card(product){
   const button=root.createElement('button'),title=root.createElement('span'),price=root.createElement('span');
   button.type='button';button.dataset.productId=product.id;
   button.className='oldx-public-card text-left border rounded-xl p-3 min-w-0';
   title.textContent=product.title;price.textContent=money.format(product.basePrice);
   title.style.overflowWrap='anywhere';title.style.display=price.style.display='block';
   button.append(title,price);
   return button;
  }
  if(grid){
   const normalize=value=>value.normalize('NFC').trim().toLocaleLowerCase(locale);
   const query=normalize($('searchInput')?.value??'');
   const matches=state.items.filter(p=>normalize(p.title+' '+p.description).includes(query));
   grid.replaceChildren(...matches.map(card));
   if(state.statuses.list==='ready'&&!matches.length){
    const empty=root.createElement('p');empty.textContent=translate('market.product.empty');grid.append(empty);
   }
  }
  if(recentSection&&recentGrid){
   const loaded=new Map(state.items.map(product=>[product.id,product]));
   const recent=recentIds.map(id=>loaded.get(id)).filter(Boolean);
   recentGrid.replaceChildren(...recent.map(card));
   recentSection.style.display=recent.length?'block':'none';
  }
 }
 function status(state){
  text('chatSellerName','market.product.conversation');
  if(recoveringRevision!==formRevision&&!exiting&&sessionScope){const ticket=model.pendingReceipt();const old=view.history.state??{};if(ticket)view.history.replaceState({...old,oldxProductRecovery:{scope:sessionScope,...ticket}},'');else if(state.command.status==='saved'&&old.oldxProductRecovery){const {oldxProductRecovery,...rest}=old;view.history.replaceState(rest,'');}}
  const blockReadStatus=state.statuses.blockState;
  const pendingBlockStatus=blockReadStatus==='ready'||blockReadStatus==='idle'?undefined:blockReadStatus;
  text('productPortStatus','market.product.'+(state.command.status==='idle'?(state.statuses.owner??state.statuses.read??state.statuses.thread??pendingBlockStatus??state.statuses.detail??state.statuses.list??'idle'):state.command.status));
  if($('productStoreDraftNotice'))$('productStoreDraftNotice').hidden=!state.authenticated||!state.storeLinked;
  const blocked=state.command.status==='loading'||state.command.canRetry||state.statuses.owner==='loading';
  const chatBlocked=blocked||options.blockEnabled===true&&!enquiryMode&&(!state.thread||state.block?.blocked);
  const savingForm=formSaveRevision===formRevision;
  for(const id of ['adSubmitBtn','productSaveDraft','productWithdraw','productRemove'])if($(id))$(id).disabled=blocked||savingForm||!state.authenticated;
  if($('chatSendButton'))$('chatSendButton').disabled=chatBlocked||!state.authenticated;
  if($('productChatBlock')){
   $('productChatBlock').hidden=!state.block;
   $('productChatBlock').disabled=blocked||typeof ports?.changeBlock!=='function';
   if(state.block)text('productChatBlock',state.block.blocked?'market.provider.unblock':'market.provider.block');
  }
  if($('productNext'))$('productNext').disabled=!state.nextCursor||state.statuses.list==='loading';if($('productStoreLink')){$('productStoreLink').hidden=!state.detail?.storeId||typeof options.openStore!=='function';}
  $('productEnquire').disabled=!state.detail||!state.authenticated;$('productOwnerInbox').disabled=!state.authenticated;
  if(productOwnsInbox()&&$('productInboxNext'))$('productInboxNext').disabled=!state.inboxCursor;if($('productHistoryNext'))$('productHistoryNext').disabled=!state.historyHasMore||state.readAcknowledgement.queueFull;
  if($('productChatRetry'))$('productChatRetry').hidden=!(state.chatCommandCanRetry||state.readAcknowledgement.canRetry);
  $('productRetry').disabled=!(state.command.canRetry||state.readAcknowledgement.canRetry);
  $('productWithdraw').disabled=blocked||savingForm||!state.canWithdraw;
  $('productRemove').disabled=blocked||savingForm||!state.owner;
  if($('fullChatInput'))$('fullChatInput').readOnly=chatBlocked;
  $('productIntegrationPanel').setAttribute('aria-busy',String(state.command.status==='loading'||savingForm));
  renderProducts(state);
  if(!exiting)photoWorkflow?.setScope(photoSession&&state.owner?{...photoSession,parentId:state.owner.id,revision:state.owner.revision}:null);publicPhotoView?.setScope(state.detail?{kind:'product',parentId:state.detail.id,expectedParentRevision:state.detail.revision}:null);
 const p=state.detail;directions?.setScope(p);for(const [id,key] of [['detailTitle','title'],['detailDescription','description'],['detailLocation','locationLabel']])if($(id))$(id).textContent=p?.[key]??'';if($('detailPrice'))$('detailPrice').textContent=p?new Intl.NumberFormat(root.documentElement.lang||'en',{style:'currency',currency:'INR'}).format(p.basePrice):'';
  if(productOwnsInbox()&&$('inboxConversationsList')){$('inboxConversationsList').replaceChildren();for(const thread of state.inbox){const b=root.createElement('button');b.type='button';b.textContent=translate('market.product.conversation');b.addEventListener('click',()=>{$('inboxModal').style.display='none';enquiryMode=false;navigate('thread',thread.id).then(()=>{if(model.snapshot().thread?.id===thread.id&&parseProductRoute(view.location.hash)?.id===thread.id)$('fullChatInput').focus();});});$('inboxConversationsList').append(b);}}
 }
 function renderPrivate(value){
  if(!value){resetPrivate();return;}
  const messages=$('fullChatMessages');
  messages.replaceChildren();
  for(const message of value.messages){
   const bubble=root.createElement('div'),text=root.createElement('span');
   text.textContent=message.text;text.style.overflowWrap='anywhere';
   bubble.dataset.senderRole=message.senderRole;bubble.append(text);messages.append(bubble);
   if(options.visibilityEnabled===true&&options.readStateEnabled===true&&options.reconciledHistoryEnabled===true&&
      typeof ports?.changeVisibility==='function'){
    const inThread=work=>()=>{
     if(bubble.isConnected&&parseProductRoute(view.location.hash)?.id===value.thread.id)
      return afterChatCommand(work);
    };
    mountMessageActions({root,bubble,translate,hide:inThread(()=>model.hideMessage(message.sequence)),
     remove:options.deleteForEveryoneEnabled===true&&message.senderRole===value.thread.role
      ?inThread(()=>model.deleteMessageForEveryone(message.sequence)):undefined});
   }
  }
  queueMicrotask(()=>{if(root.visibilityState!=='hidden'&&messages.getClientRects().length)model.acknowledgeVisible();});
 }
 model=createProductIntegration({...options,enabled,ports,onVisibilityChanged:()=>{
  options.onVisibilityChanged?.();root.dispatchEvent(new view.CustomEvent('oldx:chat-read-state-changed'));
 },onAcknowledged:()=>{options.onAcknowledged?.();root.dispatchEvent(new view.CustomEvent('oldx:chat-read-state-changed'));},onChange:status,onOwnerDraft:value=>{loadedPhotos=value?[...value.profile.photos]:[];resetForm();restoreConsent(value?.profile.locationConsent??null);if(value){$('adTitle').value=value.profile.title;$('adDesc').value=value.profile.description;$('adPrice').value=String(value.profile.basePrice);const [city,state]=value.profile.locationLabel.split(', ');if(city){if(!Array.from($('adDistrict').options).some(o=>o.value===city))$('adDistrict').add(new view.Option(city,city));$('adDistrict').value=city;}if(state)$('adState').value=state;options.restorePhotoReferences?.([...loadedPhotos]);}},onPrivate:renderPrivate});
 const panel=$('productIntegrationPanel');if(!panel)throw new Error('Existing Product integration controls unavailable');panel.hidden=false;$('productEnquire').hidden=false;$('productPortStatus').hidden=false;$('productNext').hidden=false;for(const id of ['productHistoryNext','productReloadOwner'])if($(id))$(id).hidden=false;if(productOwnsInbox()&&$('productInboxNext'))$('productInboxNext').hidden=false;for(const id of ['adPhone','adImages']){const node=$(id);if(node){const was=node.required;saved.push(()=>node.required=was);node.required=false;}}
 // Capability gaps stay visibly unavailable. They never fall through to legacy
 // contact, upload, voice, map or payment handlers under a trusted mount.
 const chatBack=root.querySelector('#fullChatPage [onclick="closeFullChatPage()"]');
 for(const node of root.querySelectorAll('#fullChatPage [onclick], #productDetailView [onclick], #productDetailView a'))if(node.id!=='chatSendButton'&&node!==chatBack&&(!directions||node!==directionsAnchor)){const was=node.hidden;saved.push(()=>node.hidden=was);node.hidden=true;}
 listen(chatBack,'click',event=>{
  event.preventDefault();event.stopImmediatePropagation();
  const state=model.snapshot(),fromEnquiry=enquiryMode;
  enquiryMode=false;
  if(fromEnquiry&&state.detail)return navigate('product',state.detail.id);
  navigate('home',null,{replace:true});
  if(!state.authenticated)return;
  if(typeof options.openInbox==='function')return options.openInbox();
  if(state.thread&&$('inboxModal')){$('inboxModal').style.display='flex';return model.loadInbox(state.thread.role);}
 },true);
 function showDraftStep(){for(let step=1;step<=4;step++)if($('wizardStage'+step))$('wizardStage'+step).style.display=step===4?'block':'none';}
 const form=$('adSubmitBtn')?.closest('form');listen(form,'submit',event=>{event.preventDefault();event.stopImmediatePropagation();save('publish');},true);
 async function save(publication){
  const version=formRevision;
  if(formSaveRevision===version)return;
  formSaveRevision=version;
  let failed=false;
  try{
   status(model.snapshot());
   const profile=publication==='withdraw'?null:await (readProfile?readProfile():readExistingProductForm({root,...options,readLocationConsent:locationConsent?.read??options.readLocationConsent,owner:model.snapshot().owner,readPhotoReferences:async()=>{const selection=photoWorkflow?.model.snapshot();if(ownedWorkflow&&selection?.changed&&selection.items.some(item=>item.status!=='uploaded'))throw Error('Pending photos');const changed=selection?.changed,staged=ownedWorkflow||changed?photoWorkflow.references():await options.readPhotoReferences?.();return changed?staged:staged?.length?staged:[...loadedPhotos];}}));
   if(version!==formRevision)return;
   if(publication==='publish'&&(!Array.isArray(profile?.photos)||profile.photos.length===0))throw new Error('Photos required');
   await model.save(profile,publication);
   if(version!==formRevision)return;
   const current=model.snapshot();
   if(current.command.status==='saved'&&current.owner)view.history.replaceState(view.history.state,'',view.location.pathname+view.location.search+productRoute('owner',current.owner.id));
  }catch{failed=true;}
  finally{
   if(formSaveRevision===version)formSaveRevision=null;
   if(version===formRevision){
    status(model.snapshot());
    if(failed)text('productPortStatus','market.product.photosUnavailable');
   }
  }
 }
 listen($('productSaveDraft'),'click',()=>save('draft'));listen($('productWithdraw'),'click',()=>save('withdraw'));listen($('productRemove'),'click',()=>model.archive());listen($('productRetry'),'click',()=>model.retry());
 listen($('productReloadOwner'),'click',()=>{const id=model.snapshot().owner?.id??parseProductRoute(view.location.hash)?.id;if(id)model.loadOwner(id);});listen($('productInboxNext'),'click',()=>{if(productOwnsInbox())model.nextInbox();});listen($('productHistoryNext'),'click',()=>model.nextHistory());listen($('productNext'),'click',()=>model.nextPage());listen($('productDiscover'),'click',()=>{navigate('home');});listen($('productOwnerInbox'),'click',()=>{enquiryMode=false;$('inboxModal').style.display='flex';model.loadInbox('seller');});
 listen($('productStoreLink'),'click',()=>{const id=model.snapshot().detail?.storeId;if(id&&typeof options.openStore==='function'){model.changeScope();options.openStore(id);}});listen($('productEnquire'),'click',()=>{enquiryMode=true;show('fullChatPage');status(model.snapshot());$('fullChatInput').focus();});
 for(const grid of [$('productGrid'),recentGrid])listen(grid,'click',event=>{
  const button=event.target.closest('[data-product-id]');
  if(!button||!grid.contains(button))return;
  event.preventDefault();event.stopImmediatePropagation();
  navigate('product',button.dataset.productId);
 },true);
 async function afterChatCommand(work){await work();const state=model.snapshot();if(state.command.status==='saved'&&state.thread){enquiryMode=false;if(parseProductRoute(view.location.hash)?.id===state.thread.id)await model.loadThread(state.thread);else await navigate('thread',state.thread.id);}}
 async function send(event){event.preventDefault();event.stopImmediatePropagation();const value=$('fullChatInput').value;await afterChatCommand(()=>enquiryMode?model.enquire(value):model.reply(value));}
 async function afterBlockCommand(work){
  const version=formRevision,hash=view.location.hash;
  await work();
  if(version===formRevision&&hash===view.location.hash&&model.snapshot().command.status==='saved')await restoreRoute();
 }
 listen($('productChatBlock'),'click',()=>{
  const block=model.snapshot().block;
  if(block&&parseProductRoute(view.location.hash)?.id===block.threadId&&
     view.confirm(translate(block.blocked?'market.chat.confirmUnblock':'market.chat.confirmBlock')))
   return afterBlockCommand(()=>model.changeBlock());
 });
 listen($('productChatRetry'),'click',()=>{
  const state=model.snapshot();
  if(!state.chatCommandCanRetry)return model.retryReadAcknowledgement();
  return state.chatBlockCanRetry?afterBlockCommand(()=>model.retry()):afterChatCommand(()=>model.retry());
 });
 listen($('chatSendButton'),'click',send,true);listen($('fullChatInput'),'keydown',event=>{if(event.key==='Enter'&&!event.isComposing)send(event);},true);
 // Search is a local filter over the already loaded bounded page; do not
 // issue a new backend list read for each keystroke. Navigation/Next owns reads.
 listen($('searchInput'),'input',event=>{event.stopImmediatePropagation();renderProducts(model.snapshot());},true);
 listen($('homeCatGrid'),'oldx:product-category',event=>{
  event.preventDefault();
  const selected=event.detail?.category;
  if(selected!=='all'&&!STORE_CATEGORY_IDS.includes(selected))return;
  const next=selected==='all'?'':selected;
  if(next===category&&model.snapshot().statuses.list==='ready')return;
  category=next;
  void model.discover({category});
 });
 async function restoreOwnerView(id,receipt){
  const version=formRevision,hash=view.location.hash;
  show('homeView');
  await model.loadOwner(id,receipt);
  if(version!==formRevision||hash!==view.location.hash)return null;
  const state=model.snapshot();
  if(!state.authenticated||state.statuses.owner!=='ready'||!state.owner)return null;
  show('sellWizardPage');
  return state.owner;
 }
 async function restoreRoute(storeId=null){const route=parseProductRoute(view.location.hash);if(!route)return;formRevision++;if(route.page==='sell'){
  if(!model.snapshot().authenticated){model.changeScope();show('homeView');return;}
  const fresh=model.startDraft(storeId);show('sellWizardPage');
  if(fresh)view.prepareSellWizard?.();else showDraftStep();
  return;
 }
 model.changeScope();if(route.page==='product'){
  show('productDetailView');
  const opened=await model.openProduct(route.id);
  if(opened&&parseProductRoute(view.location.hash)?.id===route.id){
   const previous=recentIds.indexOf(route.id);if(previous>=0)recentIds.splice(previous,1);
   recentIds.unshift(route.id);if(recentIds.length>8)recentIds.pop();
  }
  return opened;
 }else if(route.page==='owner'){await restoreOwnerView(route.id);}else if(route.page==='thread'){
  enquiryMode=false;
  const version=formRevision,hash=view.location.hash;
  show('homeView');
  await model.restoreThread(route.id);
  if(version!==formRevision||hash!==view.location.hash)return;
  const state=model.snapshot();
  if(state.authenticated&&(state.block?.threadId===route.id||state.chatCommandCanRetry||
     state.thread?.id===route.id&&state.statuses.read==='ready')){
   show('fullChatPage');
   if(root.visibilityState!=='hidden'&&$('fullChatMessages').getClientRects().length)model.acknowledgeVisible();
  }
 }else {show('homeView');if(route.page==='home'||route.page==='search'){if(route.page==='search')$('searchInput')?.focus();return model.discover({category});}else text('productPortStatus','market.product.unavailable');}}
 function navigate(page,id,{replace=false}={}){options.beforeNavigate?.();const hash=productRoute(page,id);if(hash===null)return false;if(view.location.hash!==hash)view.history[replace?'replaceState':'pushState'](view.history.state,'',view.location.pathname+view.location.search+hash);return restoreRoute(page==='sell'?id:null);}
 for(const type of managedRoutes?[]:['popstate','hashchange'])listen(view,type,event=>{if(parseProductRoute(view.location.hash)){event.stopImmediatePropagation();restoreRoute();}else model.changeScope();},true);listen(root,'oldx:locale-changed',async event=>{const version=++localeRevision;const catalog=await loadTranslator(event.detail?.locale);if(version===localeRevision){translate=key=>catalog.t(key);directions?.setTranslator(translate);locationConsent?.setTranslator(translate);applyCatalog(root,catalog);status(model.snapshot());}});listen(view,'pagehide',()=>{formRevision++;exiting=true;model.clear();});listen(view,'offline',()=>{formRevision++;model.setOnline(false);});listen(view,'online',()=>model.setOnline(true));
 listen(root,'visibilitychange',()=>{if(root.visibilityState!=='hidden'&&$('fullChatMessages').getClientRects().length)model.acknowledgeVisible();});
 const api=Object.freeze({model,changeScope,async setSession(value){
   exiting=false;
   const version=++formRevision;
   concealPrivate();
   photoSession=value?.uid&&value?.sessionId?{uid:value.uid,sessionId:value.sessionId}:null;
   const nextSessionScope=photoSession?JSON.stringify([photoSession.uid,photoSession.sessionId]):null;
   if(sessionScope!==nextSessionScope)recentIds.length=0;
   sessionScope=nextSessionScope;
   const ticket=view.history.state?.oldxProductRecovery;
   recoveringRevision=version;
   model.setSession(value);resetPrivate();resetForm();
   try{
    if(ticket&&sessionScope&&ticket.scope===sessionScope){
     const owner=await restoreOwnerView(ticket.id,{requestId:ticket.requestId});
     if(owner){
      const {oldxProductRecovery,...rest}=view.history.state??{};
      view.history.replaceState(rest,'',view.location.pathname+view.location.search+productRoute('owner',owner.id));
     }
    }else{
     if(ticket){const {oldxProductRecovery,...rest}=view.history.state??{};view.history.replaceState(rest,'');}
     if(!managedRoutes)await restoreRoute();
    }
   }finally{if(recoveringRevision===version)recoveringRevision=null;}
  },restoreRoute,navigate,show,destroy(){directions?.destroy();locationConsent?.destroy();photoWorkflow?.setScope(null);publicPhotoView?.clear();ownedWorkflow?.destroy();ownedPhotoView?.destroy();exiting=true;formRevision++;localeRevision++;listeners.forEach(remove=>remove());model.clear();resetForm();saved.forEach(restore=>restore());panel.hidden=true;if($('productStoreDraftNotice'))$('productStoreDraftNotice').hidden=true;$('productEnquire').hidden=true;$('productPortStatus').hidden=true;$('productNext').hidden=true;for(const id of ['productHistoryNext','productReloadOwner','productChatRetry'])if($(id))$(id).hidden=true;if(productOwnsInbox()&&$('productInboxNext'))$('productInboxNext').hidden=true;bindings.delete(root);}});bindings.set(root,api);status(model.snapshot());return api;
}
