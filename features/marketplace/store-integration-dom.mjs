import {mountStoreMarketingEditor} from './store-marketing-editor.mjs';
import {loadTranslator} from '../i18n/i18n.mjs';
import {bindPublicDirections,mountLocationConsent} from './public-directions.mjs';
import {buildPublicStoreCard,exportStoreCard,storeCardDownloadBrowser} from '../stores/preview-card.mjs';
import {buildPublicStoreLink,publicStoreSharePath} from '../stores/preview-share.mjs';
import {shareProviderLink} from '../service-providers/provider-mobile-share.mjs';
import {mountMandatoryPhotos} from '../media/mandatory-photos-dom.mjs';
import {mountApprovedPhotoView} from '../media/approved-photo-view.mjs';
import {refinePublicStorePage,STORE_CATEGORY_IDS} from '../stores/store-catalogue.mjs';
import {createStoreIntegration} from './store-integration.mjs';
const mounts=new WeakMap();
// Explicit existing Store-page binding. Legacy mode remains untouched by default.
export function mountStoreIntegration({root=document,enabled=false,ports,getCategory,getCategories,readPhotoReferences,photoWorkflow:injectedWorkflow,media,share,onProduct=()=>{},translate=key=>key,managedRoutes=false,...options}={}){
 mounts.get(root)?.destroy();if(!enabled)return Object.freeze({destroy(){}});const $=id=>root.getElementById(id),view=root.defaultView,listeners=[],restore=[];let revision=0,storeSaveRevision=null,photos=[],loadedCategories=null,photoSession=null,exiting=false;
 let directionsLocaleVersion=0;
 const canonicalShare=options.canonicalStoreSharingEnabled===true;
 const directionsAnchor=root.createElement('a');
 directionsAnchor.className='oldx-public-card min-h-11';
 const readPublicLocation=options.readPublicLocation??(options.publicLocationEnabled===true&&typeof ports?.detail==='function'
  ?async(scope,context)=>(await ports.detail(scope,context))?.location:null);
 const directions=bindPublicDirections({anchor:directionsAnchor,kind:'store',readPublicLocation,translate,revalidateOnClick:options.publicLocationEnabled===true});
 const locationConsent=mountLocationConsent({container:$('trustedStoreControls'),kind:'store',
  choices:options.approvedLocationChoices,translate});
 const input=$('storePhotoFile');
 const ownedWorkflow=media?.enabled===true&&!injectedWorkflow&&input
  ?mountMandatoryPhotos({root,enabled:true,kind:'store',container:input.parentElement,input,mediaClient:media.mediaClient,translate}):null;
 const ownedPhotoView=media?.enabled===true&&!options.publicPhotoView
  ?mountApprovedPhotoView({root,enabled:true,readManifest:media.readManifest,readBytes:media.readBytes,translate}):null;
 const photoWorkflow=injectedWorkflow??ownedWorkflow,publicPhotoView=options.publicPhotoView??ownedPhotoView;
 const listen=(node,type,fn,capture=false)=>{node?.addEventListener(type,fn,capture);listeners.push(()=>node?.removeEventListener(type,fn,capture));};
 if(directions||locationConsent||options.storeMarketingCardEnabled===true)listen(root,'oldx:locale-changed',async event=>{
  const version=++directionsLocaleVersion;
  const catalog=await loadTranslator(event.detail?.locale);
  if(version===directionsLocaleVersion){directions?.setTranslator(catalog.t);locationConsent?.setTranslator(catalog.t);if(editor){translate=catalog.t;editor.render();}}
 });
 const oldStyle=root.body.dataset.oldxStore;root.body.dataset.oldxStore='true';restore.push(()=>{if(oldStyle===undefined)delete root.body.dataset.oldxStore;else root.body.dataset.oldxStore=oldStyle;});
 const addProduct=$('trustedStoreAddProduct'),marketing=$('trustedStoreMarketing'),cardButton=$('trustedStoreCardDownload');
 const reload=$('trustedStoreReload');
 const shareButton=$('storeShareTopBtn'),shareStatus=$('trustedStoreShareStatus'),shareLink=$('trustedStoreShareLink');
 const catalogueFilters=$('trustedCatalogueFilters'),catalogueSearch=$('trustedCatalogueSearch'),
  catalogueCategory=$('trustedCatalogueCategory'),catalogueSort=$('trustedCatalogueSort'),
  catalogueAvailable=$('trustedCatalogueAvailable');
 const catalogueGrid=root.createElement('div');
 catalogueGrid.id='trustedCatalogueGrid';
 catalogueGrid.className='grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3';
 if(catalogueCategory){
  const original=[...catalogueCategory.childNodes];
  catalogueCategory.replaceChildren();
  restore.push(()=>catalogueCategory.replaceChildren(...original));
  for(const id of ['',...STORE_CATEGORY_IDS]){
   const option=root.createElement('option'),key=id?'store.category.'+id:'store.all';
   option.value=id;option.dataset.i18n=key;option.textContent=translate(key);
   catalogueCategory.append(option);
  }
 }
 function renderCatalogue(state){
  catalogueGrid.replaceChildren();
  if(catalogueFilters&&(!state.store||state.status!=='loading'))
   catalogueFilters.hidden=!state.store||!state.items.length;
  if(!state.store){
   if(catalogueSearch)catalogueSearch.value='';
   if(catalogueCategory)catalogueCategory.value='';
   if(catalogueSort)catalogueSort.value='';
   if(catalogueAvailable)catalogueAvailable.checked=false;
   return;
  }
  const locale=root.documentElement.lang||'en';
  const items=refinePublicStorePage(state.items,{locale,query:catalogueSearch?.value,
   category:catalogueCategory?.value,sort:catalogueSort?.value,availableOnly:catalogueAvailable?.checked});
  if(!items.length&&state.status==='ready'){
   const message=root.createElement('p');
   message.setAttribute('role','status');
   message.textContent=translate(state.items.length?'market.store.noPageMatches':'market.product.empty');
   catalogueGrid.append(message);
  }
  const money=new Intl.NumberFormat(locale,{style:'currency',currency:'INR'});
  for(const product of items){
   const button=root.createElement('button');button.type='button';button.className='oldx-public-card';
   button.textContent=product.title+' — '+money.format(product.basePrice);
   button.addEventListener('click',()=>onProduct(product.id));catalogueGrid.append(button);
  }
 }
 listen(catalogueSearch,'input',()=>renderCatalogue(model.snapshot()));
 for(const control of [catalogueCategory,catalogueSort,catalogueAvailable])
  listen(control,'change',()=>renderCatalogue(model.snapshot()));
 function clearShare(){
  shareButton.disabled=false;
  if(shareStatus)shareStatus.textContent='';
  if(shareLink){shareLink.value='';shareLink.hidden=true;}
 }
 const canAddProduct=state=>view.location.hash==='#store'&&state.authenticated&&state.owner&&['ready','saved'].includes(state.status)&&typeof options.onAddProduct==='function';
 const editor=options.storeMarketingCardEnabled===true&&$('storeMarketingEditor')
  ?mountStoreMarketingEditor({root,ports,media,translate:key=>translate(key),getOwner:()=>model.snapshot().owner}):null;
 const model=createStoreIntegration({...options,enabled,ports,onOwnerSaved:(profile,publication)=>{photos=[...profile.photos];if(publication==='withdraw')editor?.restore(null);},onOwnerDraft:value=>{editor?.restore(value?.profile.marketing);locationConsent?.restore(value?.profile.locationConsent??null);options.restoreLocationConsent?.(value?.profile.locationConsent??null);photos=value?[...value.profile.photos]:[];loadedCategories=value?(value.profile.categories??[value.profile.category]):null;for(const input of root.querySelectorAll('input[name="storeCategory"]'))input.checked=!!loadedCategories?.includes(input.value);$('storeShopName').value=value?.profile.name??'';$('trustedStoreDescription').value=value?.profile.description??'';$('trustedStoreLocality').value=value?.profile.locationLabel??'';},onChange:state=>{
  if(!exiting)photoWorkflow?.setScope(photoSession&&state.owner?{...photoSession,parentId:state.owner.id,revision:state.owner.revision}:null);
  if(addProduct)addProduct.hidden=!canAddProduct(state);
  if(!state.store)clearShare();
  if(marketing){
   marketing.hidden=!state.store;
   if(!state.store){cardButton.disabled=false;$('trustedStoreCardStatus').textContent='';}
  }
  const status=$('trustedStoreStatus');status.hidden=false;status.style.display='block';status.textContent=translate(state.status.startsWith('marketing')?'market.store.'+state.status:'market.product.'+state.status);const saveBusy=storeSaveRevision===revision;const disableSave=!state.authenticated||state.status==='loading'||state.canRetry||saveBusy;$('saveStoreBtn').disabled=disableSave;for(const id of ['trustedStorePublish','trustedStoreWithdraw','trustedStoreLoad'])$(id).disabled=disableSave;
  if(reload)reload.hidden=!/^#store-[A-Za-z0-9_-]{1,100}$/.test(view.location.hash)||!['unavailable','error'].includes(state.status);
  $('trustedStoreRetry').disabled=!state.canRetry;$('trustedStoreNext').hidden=!state.store;$('trustedStoreNext').disabled=!state.nextCursor;
  renderCatalogue(state);
  const grid=$('homeStoresGrid');if(grid){grid.replaceChildren();for(const item of state.directory){const button=root.createElement('button');button.type='button';button.className='oldx-public-card';button.textContent=item.name;button.addEventListener('click',()=>api.open(item.id));grid.append(button);}if($('trustedDirectoryStatus')){$('trustedDirectoryStatus').hidden=state.directoryStatus==='idle';$('trustedDirectoryStatus').textContent=translate(state.directoryStatus==='ready'&&!state.directory.length?'market.store.noStores':'market.product.'+state.directoryStatus);}
   if($('homeStoresSection'))$('homeStoresSection').style.display='block';if($('trustedDirectoryNext'))$('trustedDirectoryNext').disabled=!state.directoryCursor;}
  const wrap=$('storePublicWrap');wrap.replaceChildren();directions?.setScope(state.store);if(publicPhotoView?.element)wrap.append(publicPhotoView.element);publicPhotoView?.setScope(state.store?{kind:'store',parentId:state.store.id,expectedParentRevision:state.store.revision}:null);if(state.store){for(const key of ['name','description','locationLabel']){const p=root.createElement(key==='name'?'h2':'p');p.textContent=state.store[key];p.style.overflowWrap='anywhere';wrap.append(p);}if(directions)wrap.append(directionsAnchor);wrap.append(catalogueGrid);}$('storeShareTopBtn').style.display=state.store?'block':'none';
 }});
 for(const id of ['storeOwnerName','storeAddress','storeMobile','storeWhatsapp']){const n=$(id),required=n.required;restore.push(()=>n.required=required);const disabled=n.disabled;restore.push(()=>n.disabled=disabled);n.required=false;n.disabled=true;}
 const filter=$('trustedStoreFilter');if(filter){filter.replaceChildren();for(const id of ['',...STORE_CATEGORY_IDS]){const option=root.createElement('option');option.value=id;option.textContent=translate(id?'store.category.'+id:'market.store.allCategories');filter.append(option);}filter.hidden=false;listen(filter,'change',()=>{model.changeScope();model.discover({category:filter.value});});}if($('trustedStoreBrowse')){$('trustedStoreBrowse').hidden=false;listen($('trustedStoreBrowse'),'click',()=>model.discover({category:filter?.value??''}));}
 for(const id of ['trustedStoreControls','trustedDirectoryNext'].filter(id=>$(id)))$(id).hidden=false;
 async function save(publication){
  const version=revision;
  // Unlike model.save(), photo references may resolve asynchronously BEFORE
  // the request is reserved. Only one form preparation can run per UI scope.
  if(storeSaveRevision===version)return;
  storeSaveRevision=version;
  const writeIds=['saveStoreBtn','trustedStorePublish','trustedStoreWithdraw','trustedStoreLoad'];
  for(const id of writeIds)if($(id))$(id).disabled=true;
  try{
   const marketing=publication==='withdraw'?undefined:editor?.read();
   if(marketing===null){
    $('trustedStoreStatus').textContent=translate('market.store.marketing.invalid');
    return;
   }
   const choice=(locationConsent?.read??options.readLocationConsent)?.();
   const location=choice===undefined?{}:{locationConsent:structuredClone(choice)};
   const controls=Array.from(root.querySelectorAll('input[name="storeCategory"]')),checked=controls.filter(n=>n.checked).map(n=>n.value),categories=getCategories?getCategories():controls.length?(loadedCategories?.length&&checked.includes(loadedCategories[0])?[loadedCategories[0],...checked.filter(v=>v!==loadedCategories[0])]:checked):loadedCategories??[getCategory()];const selection=photoWorkflow?.model.snapshot();if(ownedWorkflow&&selection?.changed&&selection.items.some(item=>item.status!=='uploaded'))throw Error('Pending photo');const photoChanged=selection?.changed,selected=ownedWorkflow||photoChanged?photoWorkflow.references():await readPhotoReferences?.(),profile={name:$('storeShopName').value,description:$('trustedStoreDescription').value,locationLabel:$('trustedStoreLocality').value,category:categories[0],categories,...location,...(marketing?{marketing}:{}),photos:photoChanged?selected:selected?.length?selected:[...photos]};if(version!==revision||exiting)return;if(publication==='publish'&&!profile.photos.length)throw new Error();await model.save(profile,publication);
  }catch{
   if(version===revision&&!exiting)$('storeSaveNotice').textContent=translate('market.product.photosUnavailable');
  }finally{
   if(storeSaveRevision===version)storeSaveRevision=null;
   if(version===revision&&!exiting){
    const state=model.snapshot();
    const disabled=!state.authenticated||state.status==='loading'||state.canRetry;
    for(const id of writeIds)if($(id))$(id).disabled=disabled;
   }
  }
 }

 listen(cardButton,'click',async()=>{
  if(cardButton.disabled)return;
  const state=model.snapshot(),scope=revision,href=view.location.href,store=state.store;

  const current=()=>{const latest=model.snapshot().store;return scope===revision&&href===view.location.href&&
   !!latest&&latest.id===store?.id&&latest.revision===store?.revision;};
  cardButton.disabled=true;
  let result={ok:false};
  if(canonicalShare&&options.storeMarketingCardEnabled===true){
   const path=publicStoreSharePath(store?.id);
   if(path&&Number.isSafeInteger(store.revision)&&store.revision>0){
    const locale=['gu','hi'].includes(root.documentElement.lang)?'-'+root.documentElement.lang:'';
    try{
     const response=await view.fetch(path+'/card-'+store.revision+locale+'.png',{cache:'no-store',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer'});
     if(response.ok&&response.headers.get('Content-Type')==='image/png'&&current()){
      const blob=await response.blob();
      if(current()&&blob.size>0){
       const url=view.URL.createObjectURL(blob);
       try{
        const anchor=root.createElement('a');
        anchor.href=url;
        anchor.download='bajuto-store-'+store.id+'.png';
        root.body.append(anchor);
        try{anchor.click();}finally{anchor.remove();}
        result={ok:true};
       }finally{view.setTimeout(()=>view.URL.revokeObjectURL(url),1000);}
      }
     }
    }catch{/* The existing localized status reports an unavailable card. */}
   }
  }else{
   const category=store?.category?translate('store.category.'+store.category):'';
   const card=buildPublicStoreCard({store,category,caption:translate('market.store.cardCaption'),pageUrl:href,origin:view.location.origin,canonical:canonicalShare});
   result=await exportStoreCard(card,storeCardDownloadBrowser(root),current);
  }
  if(current()){
   cardButton.disabled=false;
   $('trustedStoreCardStatus').textContent=translate(result.ok?'market.store.cardRequested':'market.store.cardUnavailable');
  }
 });
 listen(addProduct,'click',()=>{const state=model.snapshot();if(canAddProduct(state))options.onAddProduct(state.owner.id);});
 if(reload){
  listen(reload,'click',async()=>{
   if(reload.hidden)return;
   const hash=view.location.hash;
   const focused=root.activeElement===reload;
   const opened=await route();
   if(!focused||exiting||view.location.hash!==hash||root.activeElement!==root.body)return;
   if(!reload.hidden){reload.focus();return;}
   const heading=opened&&$('storePublicWrap').querySelector('h2');
   if(heading){heading.tabIndex=-1;heading.focus();}
  });
  restore.push(()=>{reload.hidden=true;});
 }
 listen($('trustedDirectoryNext'),'click',()=>model.nextDirectory());listen($('createStoreForm'),'submit',event=>{event.preventDefault();event.stopImmediatePropagation();save('draft');},true);for(const [id,publication]of [['trustedStorePublish','publish'],['trustedStoreWithdraw','withdraw']])listen($(id),'click',()=>save(publication));listen($('trustedStoreRetry'),'click',()=>model.retry());listen($('trustedStoreLoad'),'click',()=>model.loadOwner());listen($('trustedStoreNext'),'click',()=>model.nextPage());
 listen(shareButton,'click',async event=>{
  event.preventDefault();event.stopImmediatePropagation();
  const {store}=model.snapshot(),scope=revision;
  if(!store||shareButton.disabled)return;
  const link=buildPublicStoreLink({pageUrl:view.location.href,origin:view.location.origin,storeId:store.id,canonical:canonicalShare});
  if(!link.ok)return;
  if(typeof share==='function')return share({storeId:store.id,title:store.name,relativeUrl:canonicalShare?new URL(link.url).pathname:'#store-'+store.id});
  const current=()=>{
   const latest=model.snapshot().store;
   return !exiting&&scope===revision&&view.location.hash==='#store-'+store.id&&
    latest?.id===store.id&&latest.revision===store.revision;
  };
  clearShare();
  shareButton.disabled=true;
  const navigator=view.navigator;
  const result=await shareProviderLink({title:store.name,text:'',url:link.url},{
   share:typeof navigator.share==='function'?data=>navigator.share(data):undefined,
   writeText:typeof navigator.clipboard?.writeText==='function'?url=>{
    if(!current())throw new Error('Store changed');
    return navigator.clipboard.writeText(url);
   }:undefined
  });
  if(!current())return;
  shareButton.disabled=false;
  if(result.code==='SHARE_CANCELLED')return;
  if(shareStatus)shareStatus.textContent=translate(result.ok
   ?(result.method==='clipboard'?'market.store.shareCopied':'market.store.shareSent')
   :'market.store.shareManual');
  if(!result.ok&&shareLink){shareLink.value=link.url;shareLink.hidden=false;shareLink.focus();shareLink.select();}
 },true);
 async function route(){
  const hash=view.location.hash,ownerRoute=hash==='#store';
  if(!ownerRoute&&!/^#store-[A-Za-z0-9_-]{1,100}$/.test(hash))return;
  $('storePage').style.display='block';
  for(const id of ['homeView','sellWizardPage','productDetailView','fullChatPage','profilePage','productSkeletonSlide','fullEditPage']){
   if($(id))$(id).style.display='none';
  }
  revision++;
  if(ownerRoute){
   model.changeScope();
   const ownerSession=model.snapshot().authenticated;
   $('storeFormWrap').style.display=ownerSession?'block':'none';
   $('storePublicWrap').style.display='none';
   if(ownerSession){view.renderStoreCategoryChoices?.();await model.loadOwner();}
  }else{
   $('storeFormWrap').style.display='none';
   $('storePublicWrap').style.display='block';
   return model.open(hash.slice(7));
  }
 }
 for(const type of managedRoutes?[]:['hashchange','popstate'])listen(view,type,event=>{if(view.location.hash==='#store'||view.location.hash.startsWith('#store-')){event.stopImmediatePropagation();route();}else {$('storePage').style.display='none';model.changeScope();}},true);listen(view,'pagehide',()=>{exiting=true;revision++;model.clear();});
 const api=Object.freeze({model,discover:options=>model.discover(options),restoreRoute:route,open(id){options.beforeNavigate?.();if(!/^[A-Za-z0-9_-]{1,100}$/.test(id))return;view.history.pushState(view.history.state,'',view.location.pathname+view.location.search+'#store-'+id);return route();},async setSession(value){exiting=false;photoSession=value?.uid&&value?.sessionId?{uid:value.uid,sessionId:value.sessionId}:null;revision++;model.setSession(value);if(!model.snapshot().authenticated)$('storeFormWrap').style.display='none';if(!managedRoutes)return route();},destroy(){directionsLocaleVersion++;directions?.destroy();locationConsent?.destroy();editor?.destroy();directionsAnchor.remove();exiting=true;photoWorkflow?.setScope(null);publicPhotoView?.clear();ownedWorkflow?.destroy();ownedPhotoView?.destroy();revision++;listeners.forEach(fn=>fn());model.clear();restore.forEach(fn=>fn());$('trustedStoreControls').hidden=true;if($('trustedDirectoryNext'))$('trustedDirectoryNext').hidden=true;$('trustedStoreNext').hidden=true;$('trustedStoreStatus').hidden=true;mounts.delete(root);}});mounts.set(root,api);return api;
}
