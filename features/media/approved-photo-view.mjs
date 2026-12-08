import {loadTranslator} from '../i18n/i18n.mjs';
import {imageContentType} from './mandatory-photos.mjs';
import {createBoundedRead} from '../shared/bounded-read.mjs';
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(v);
// Explicit mount only; injected guest ports must enforce publication/revocation.
// No remote URL fallback. Each scope change revokes every generated Blob URL.
function mountPhotoView({enabled=false,root=document,container,readManifest,readBytes,translate=k=>k,timeoutMs=5000}={},providerScope=false){
 if(enabled!==true)return Object.freeze({setScope(){},clear(){},destroy(){}});
 const view=root.defaultView,element=root.createElement('div'),status=root.createElement('p'),images=root.createElement('div'),retry=root.createElement('button');element.style.cssText='max-width:100%;min-width:0';status.setAttribute('role','status');status.setAttribute('aria-live','polite');
 retry.type='button';retry.hidden=true;retry.className='min-h-11 px-3';retry.textContent=translate('media.retryDelivery');
 element.append(status,images,retry);container?.append(element);let scope=null,urls=[],lastStatus='idle',localeVersion=0,alive=true,visible=typeof view.IntersectionObserver!=='function',requested=false;
 const clear=()=>{for(const url of urls)view.URL.revokeObjectURL(url);urls=[];images.replaceChildren();};
 const reader=createBoundedRead({timeoutMs,read:async(r,context)=>{
  if(typeof readManifest!=='function'||typeof readBytes!=='function')throw Error('Inactive media ports');
  const meta=await readManifest(r,context);if(context.signal.aborted||meta?.ok!==true||meta.parentId!==r.parentId||meta.parentRevision!==r.expectedParentRevision||!Number.isSafeInteger(meta.photoRevision)||meta.photoRevision<1||!Array.isArray(meta.photos)||meta.photos.length<1||meta.photos.length>(providerScope?7:r.kind==='store'?1:6))throw Error('Unavailable');
  if(meta.photos.some(p=>!p||typeof p.imageId!=='string'||!/^[A-Za-z0-9_-]{20,80}$/.test(p.imageId)||!id(p.derivativeId)||!Number.isSafeInteger(p.version)||p.version<1)||
     new Set(meta.photos.map(p=>p.imageId)).size!==meta.photos.length)throw Error('Invalid image');
  const photos=meta.photos.map(p=>({imageId:p.imageId,derivativeId:p.derivativeId,version:p.version}));
  const batch=new AbortController();
  const cancelBatch=()=>batch.abort();
  context.signal.addEventListener('abort',cancelBatch,{once:true});
  let result;
  try{
   result=await Promise.all(photos.map(async p=>{
    const response=await readBytes({...r,expectedPhotoRevision:meta.photoRevision,imageId:p.imageId},{...context,signal:batch.signal});
    const type=response?.headers?.['Content-Type'];
    if(response?.ok!==true||!(response.bytes instanceof Uint8Array)||response.bytes.length<1||response.bytes.length>3*1024*1024||!['image/webp','image/png','image/jpeg'].includes(type)||imageContentType(response.bytes)!==type)throw Error('Unavailable');
    return {bytes:new Uint8Array(response.bytes),type};
   }));
  }catch(error){
   cancelBatch();
   throw error;
  }finally{
   context.signal.removeEventListener('abort',cancelBatch);
  }
  if(context.signal.aborted)throw Error('Cancelled media');
  const fresh=await readManifest(r,context);if(fresh?.ok!==true||fresh.parentId!==r.parentId||fresh.parentRevision!==r.expectedParentRevision||fresh.photoRevision!==meta.photoRevision||!Array.isArray(fresh.photos)||JSON.stringify(fresh.photos.map(p=>({imageId:p.imageId,derivativeId:p.derivativeId,version:p.version})))!==JSON.stringify(photos))throw Error('Revoked media');return result;
 },project:v=>Array.isArray(v)&&v.length?v:null,onChange:state=>{lastStatus=state.status;clear();retry.hidden=!['error','unavailable'].includes(state.status);status.textContent=state.status==='loading'?translate('media.loadingPhotos'):state.status==='ready'||state.status==='idle'?'':translate('media.deliveryUnavailable');element.setAttribute('aria-busy',String(state.status==='loading'));if(state.status==='ready')for(const row of state.snapshot){const image=root.createElement('img'),url=view.URL.createObjectURL(new Blob([row.bytes],{type:row.type}));urls.push(url);image.src=url;image.alt=translate('media.publicPreview');image.style.cssText='max-width:100%;height:auto;object-fit:contain';images.append(image);}}});
 const loadVisible=()=>{if(alive&&visible&&scope&&!requested){requested=true;void reader.load(scope);}};
 let observer=null;if(typeof view.IntersectionObserver==='function'){observer=new view.IntersectionObserver(entries=>{if(!alive)return;visible=entries.some(entry=>entry.isIntersecting);loadVisible();},{rootMargin:'200px'});observer.observe(element);}
 const locale=async event=>{const version=++localeVersion,catalog=await loadTranslator(event.detail?.locale);if(!alive||version!==localeVersion)return;translate=k=>catalog.t(k);retry.textContent=translate('media.retryDelivery');status.textContent=lastStatus==='loading'?translate('media.loadingPhotos'):['ready','idle'].includes(lastStatus)?'':translate('media.deliveryUnavailable');for(const image of images.children)image.alt=translate('media.publicPreview');};root.addEventListener('oldx:locale-changed',locale);
 const exit=()=>{scope=null;requested=false;reader.clear();};view.addEventListener('pagehide',exit);
 function refresh(){if(alive&&scope){requested=false;reader.clear();loadVisible();}}
 const retryVisible=()=>{if(!retry.hidden)refresh();};
 retry.addEventListener('click',retryVisible);
 return Object.freeze({element,setScope(value){const next=value&&(providerScope?['provider']:['product','store']).includes(value.kind)&&id(value.parentId)&&Number.isSafeInteger(value.expectedParentRevision)&&value.expectedParentRevision>0?{kind:value.kind,parentId:value.parentId,expectedParentRevision:value.expectedParentRevision}:null;if(JSON.stringify(next)===JSON.stringify(scope))return;scope=next;requested=false;reader.clear();loadVisible();},refresh,clear:exit,destroy(){alive=false;observer?.disconnect();localeVersion++;retry.removeEventListener('click',retryVisible);root.removeEventListener('oldx:locale-changed',locale);exit();view.removeEventListener('pagehide',exit);element.remove();}});
}

export const mountApprovedPhotoView=options=>mountPhotoView(options);
export const mountApprovedProviderPhotoView=options=>mountPhotoView(options,true);
