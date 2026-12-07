import {mountInAppAnnouncements} from './in-app-announcements.mjs';
import {mountUnifiedInbox} from '../chat/unified-inbox-dom.mjs';
import {mountAccountDataRequests} from '../privacy/account-data-requests.mjs';
import {mountProductIntegration} from './product-integration-dom.mjs';
import {mountStoreIntegration} from './store-integration-dom.mjs';
import {parseProductRoute} from './product-route.mjs';
import {parseServicePreviewRoute} from '../service-providers/preview-route.mjs';
import {parseSampleInboxRoute} from '../service-providers/preview-inbox-route.mjs';
import {parseSampleConversationRoute} from '../service-providers/preview-conversation.mjs';
import {createFirebaseMarketplaceIntegration} from './firebase-integration.mjs';
import {createMarketplaceNavigation} from './navigation-integration.mjs';
import {createMarketplaceSessionIntegration,providerSessionBinding} from './session-integration.mjs';
// Explicit host for existing main-page widgets. The existing feature parsers and
// controllers own their URLs; this host only selects a binding. No Auth listener,
// endpoint, Firebase config, browser redirect or transport is constructed here.
export function mountMarketplaceHost({root=document,enabled=false,product={},store={},providers,inbox={},announcements={},accountDataRequests={},onView=()=>{}}={}){
 if(enabled!==true)return Object.freeze({setSession:async()=>false,go:async()=>false,restoreRoute:async()=>false,destroy(){}});
 const view=root.defaultView,listeners=[];let navigation,products,stores,unifiedInbox,active=true;
 const listen=(node,type,fn)=>{node?.addEventListener(type,fn,true);listeners.push(()=>node?.removeEventListener(type,fn,true));};
 if(inbox.enabled===true)unifiedInbox=mountUnifiedInbox({...inbox,root,enabled:true,openConversation:row=>{root.getElementById('inboxModal').style.display='none';if(row.kind==='product')return products.navigate('thread',row.threadId);return navigation.go('conversation',{providerId:row.providerId,enquiryId:row.threadId});}});
 const cancelProviders=()=>providers?.navigation?.changeScope?.();
 function openInbox(){root.getElementById('inboxModal').style.display='flex';return unifiedInbox.open();}
 products=mountProductIntegration({...product,root,enabled,managedRoutes:true,beforeNavigate:()=>{stores?.model.changeScope();cancelProviders();},openInbox:unifiedInbox?openInbox:product.openInbox,openStore:id=>navigation.go('store',id)});
 stores=mountStoreIntegration({...store,root,enabled,managedRoutes:true,beforeNavigate:()=>{products.model.changeScope();cancelProviders();},onProduct:id=>navigation.go('product',id),onAddProduct:id=>products.navigate('sell',id)});
 function directory(){view.history.pushState(view.history.state,'',view.location.pathname+view.location.search+'#stores');products.show('homeView');return stores.discover({category:root.getElementById('trustedStoreFilter')?.value??''});}
 navigation=createMarketplaceNavigation({enabled,product:{changeScope:()=>products.model.changeScope(),discover:()=>products.navigate('home'),openProduct:id=>products.navigate('product',id)},store:{changeScope:()=>stores.model.changeScope(),open:id=>stores.open(id),discover:directory},providers:providers?.navigation,onView});
 async function restoreRoute(){
  if(!active)return false;const hash=view.location.hash;
  navigation.clear();
  if(hash==='#profile'){
   products.show('profilePage');
   root.dispatchEvent(new view.Event('oldx:trusted-profile-view'));
   return true;
  }
  if(parseProductRoute(hash))return products.restoreRoute();
  if(hash==='#store'||/^#store-[A-Za-z0-9_-]{1,100}$/.test(hash))return stores.restoreRoute();
  if(hash==='#stores'){products.show('homeView');return stores.discover({category:root.getElementById('trustedStoreFilter')?.value??''});}
  const publicRoute=parseServicePreviewRoute(hash);
  if(publicRoute?.view==='browse')return navigation.go('providers');
  if(publicRoute?.view==='profile')return navigation.go('provider',publicRoute.providerId);
  const inbox=hash.startsWith('#inbox/')?parseSampleInboxRoute(hash):null;
  if(inbox)return navigation.go('inbox',inbox.enquiryId?{providerId:inbox.providerId,enquiryId:inbox.enquiryId}:inbox.providerId);
  const conversation=hash.startsWith('#conversation/')?parseSampleConversationRoute(hash):null;
  if(conversation)return navigation.go('conversation',{providerId:conversation.providerId,enquiryId:conversation.enquiryId});
  products.show('homeView');
  return hash===''?products.model.discover():false;
 }
 let traversalUrl=null,traversalTimer;
 listen(view,'popstate',event=>{
  event.stopImmediatePropagation();
  // Fragment traversal dispatches popstate followed by hashchange.
  traversalUrl=view.location.href;
  view.clearTimeout(traversalTimer);
  traversalTimer=view.setTimeout(()=>{traversalUrl=null;},0);
  restoreRoute();
 });
 listen(view,'hashchange',event=>{
  event.stopImmediatePropagation();
  if(event.newURL===traversalUrl){traversalUrl=null;return;}
  restoreRoute();
 });
 listen(root.getElementById('trustedStoreBrowse'),'click',event=>{event.preventDefault();event.stopImmediatePropagation();navigation.go('stores');});
 if(providers?.navigation)for(const node of root.querySelectorAll('a[href="./service-preview.html?mode=website#services"]'))listen(node,'click',event=>{event.preventDefault();event.stopImmediatePropagation();navigation.go('providers');});
 if(unifiedInbox)for(const node of [root.getElementById('productOwnerInbox'),...root.querySelectorAll('[onclick="openInboxModal()"]')])listen(node,'click',event=>{event.preventDefault();event.stopImmediatePropagation();openInbox();});
 const notices=mountInAppAnnouncements({root,port:announcements,translate:announcements.translate});
 const requests=mountAccountDataRequests({...accountDataRequests,root});
 const sessions=createMarketplaceSessionIntegration({enabled,bindings:[products,stores,...(unifiedInbox?[unifiedInbox]:[]),...(requests?[requests]:[]),...(notices?[notices]:[]),...(providers?.journey?[providerSessionBinding(providers.journey)]:[])]});
 return Object.freeze({product:products,store:stores,inbox:unifiedInbox,restoreRoute,async setSession(value){
  // Hide private routes synchronously while Auth fanout and trusted reads settle.
  // The hash remains unchanged for a later authorized restore.
  if(active&&['sell','owner','thread'].includes(parseProductRoute(view.location.hash)?.page))products.show('homeView');
  const result=sessions.setSession(value);
  if(await result&&active){await restoreRoute();return true;}
  return false;
 },go:(page,id)=>navigation.go(page,id),async destroy(){active=false;view.clearTimeout(traversalTimer);listeners.forEach(fn=>fn());navigation.clear();await sessions.logout();requests?.destroy();notices?.destroy();unifiedInbox?.destroy();products.destroy();stores.destroy();}});
}

// Explicit entry point for the existing website and an approved staging transport.
export function mountFirebaseMarketplaceHost({
 enabled=false,root=document,firebase={},product={},store={},bindProviders,translate,onView
}={}){
 const {auth,sendCommand,sendRead}=firebase;
 if(enabled!==true||auth?.app?.options?.projectId!=='oldx-staging'||
    typeof auth.onIdTokenChanged!=='function'||typeof sendCommand!=='function'||typeof sendRead!=='function')return null;

 let host,initialSession=null,active=true,sessionVersion=0;
 async function applySession(value){
  const version=++sessionVersion;
  await host.setSession(value);
  // Guest listing discovery uses the public port and never needs a credential.
  if(!value&&active&&version===sessionVersion&&root.defaultView.location.hash==='')await host.restoreRoute();
 }
 const integration=createFirebaseMarketplaceIntegration({...firebase,enabled:true,onSession(value){
  if(!active)return;
  if(host)void applySession(value);
  else initialSession=value;
 }});
 try{
  const providers=bindProviders?.({provider:integration.provider,messaging:integration.providerMessaging,
   readRetainedHistory:integration.accountDataRequests.readRetainedHistory});
  host=mountMarketplaceHost({root,enabled:true,providers,onView,
   product:{translate,...product,ports:integration.product,media:integration.productMedia,
    readStateEnabled:firebase.readStateEnabled===true,
    reconciledHistoryEnabled:firebase.readStateEnabled===true&&firebase.productReconciledHistoryEnabled===true,
    visibilityEnabled:firebase.productVisibilityEnabled===true,
    deleteForEveryoneEnabled:firebase.productDeleteForEveryoneEnabled===true,
    blockEnabled:firebase.productBlockEnabled===true},
   store:{translate,...store,ports:integration.store,media:integration.storeMedia},
   announcements:{translate,...integration.announcements},
   inbox:{translate,...integration.inbox,
    readRetainedHistory:integration.accountDataRequests.enabled&&integration.accountDataRequests.processingEnabled
     ?integration.accountDataRequests.readRetainedHistory:undefined},accountDataRequests:{translate,...integration.accountDataRequests}});
 }catch(error){
  active=false;
  integration.destroy();
  throw error;
 }
 void applySession(initialSession);
 initialSession=null;
 return Object.freeze({
  product:host.product,store:host.store,inbox:host.inbox,go:host.go,restoreRoute:host.restoreRoute,
  readRetainedHistory:integration.accountDataRequests.readRetainedHistory,
  async destroy(){
   if(!active)return;
   active=false;
   try{integration.destroy();}
   finally{await host.destroy();}
  }
 });
}
