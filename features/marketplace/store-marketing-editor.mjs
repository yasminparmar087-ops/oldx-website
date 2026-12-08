import {marketingConsent} from '../stores/marketing-consent.mjs';

const empty=()=>({ownerName:null,contact:null,photos:[]});
const key=photo=>JSON.stringify(photo);

export function mountStoreMarketingEditor({root,ports,media,translate,getOwner}){
 const $=id=>root.getElementById(id);
 const panel=$('storeMarketingEditor'),nameOn=$('storeMarketingNameOn'),name=$('storeMarketingName');
 const contactOn=$('storeMarketingContactOn'),type=$('storeMarketingType'),number=$('storeMarketingNumber');
 const browse=$('storeMarketingBrowse'),next=$('storeMarketingNext'),choices=$('storeMarketingChoices');
 const selected=$('storeMarketingSelected'),status=$('storeMarketingStatus'),view=root.defaultView;
 let photos=[],cursor=null,pending=null,urls=[],statusKey='';
 panel.hidden=false;
 function tell(message){statusKey=message;status.textContent=message?translate(message):'';}
 function render(){
  name.disabled=!nameOn.checked;
  type.disabled=number.disabled=!contactOn.checked;
  selected.replaceChildren();
  photos.forEach((photo,index)=>{
   const button=root.createElement('button');
   button.type='button';
   button.className='oldx-public-card min-h-11';
   button.textContent=translate('market.store.marketing.remove')+' '+(index+1);
   button.addEventListener('click',()=>{
    photos=photos.filter(row=>row.imageId!==photo.imageId);
    render();
   });
   selected.append(button);
  });
  for(const button of choices.querySelectorAll('button')){
   const chosen=photos.some(photo=>key(photo)===button.dataset.choice);
   button.setAttribute('aria-pressed',String(chosen));
   button.disabled=!chosen&&photos.length>=3;
  }
  tell(statusKey);
 }
 function clearChoices(){
  pending?.abort();pending=null;
  for(const url of urls)view.URL.revokeObjectURL(url);
  urls=[];cursor=null;choices.replaceChildren();next.hidden=true;browse.disabled=false;
 }
 async function page(after=null){
  clearChoices();
  const owner=getOwner();
  if(!owner?.id||typeof ports.list!=='function'||typeof media?.readManifest!=='function'){
   tell('market.store.marketing.noPhotos');return;
  }
  const controller=new AbortController();
  pending=controller;
  const signal=view.AbortSignal.any([controller.signal,view.AbortSignal.timeout(5000)]);
  const active=()=>pending===controller&&!signal.aborted&&getOwner()?.id===owner.id;
  const context={signal};
  browse.disabled=true;
  tell('market.product.loading');
  try{
   const result=await ports.list({kind:'product',storeId:owner.id,category:'',limit:4,cursor:after},context);
   if(!active()||result?.ok!==true||!Array.isArray(result.items)||result.items.length>4)throw Error('Unavailable');
   const items=await Promise.all(result.items.map(async product=>{
    if(product?.storeId!==owner.id||typeof product.title!=='string')return null;
    const scope={kind:'product',parentId:product.id,expectedParentRevision:product.revision};
    const manifest=await media.readManifest(scope,context);
    if(manifest?.ok!==true||manifest.parentId!==product.id||manifest.parentRevision!==product.revision||
      !Array.isArray(manifest.photos)||manifest.photos.length>6)return null;
    return {product,scope,manifest};
   }));
   if(!active())return;
   for(const {product,scope,manifest} of items.filter(Boolean))manifest.photos.forEach((item,index)=>{
    const photo={productId:product.id,productRevision:product.revision,photoRevision:manifest.photoRevision,imageId:item?.imageId,version:item?.version};
    if(!marketingConsent({...empty(),photos:[photo]}))return;
    const button=root.createElement('button');
    button.type='button';
    button.className='oldx-public-card min-h-11';
    button.textContent=product.title+' · '+(index+1);
    button.dataset.choice=key(photo);
    button.addEventListener('click',()=>{
     if(photos.some(row=>key(row)===key(photo)))photos=photos.filter(row=>key(row)!==key(photo));
     else if(photos.length<3)photos=[...photos,photo];
     render();
    });
    choices.append(button);
    if(typeof media.readBytes==='function')void Promise.resolve().then(()=>media.readBytes({
     ...scope,expectedPhotoRevision:manifest.photoRevision,imageId:item.imageId
    },context)).then(result=>{
     const type=result?.headers?.['Content-Type'];
     if(!active()||result?.ok!==true||!['image/jpeg','image/png','image/webp'].includes(type)||
      !(result.bytes instanceof Uint8Array)||result.bytes.length<1||result.bytes.length>3*1024*1024)return;
     const url=view.URL.createObjectURL(new view.Blob([result.bytes],{type}));
     urls.push(url);
     const img=root.createElement('img');
     img.src=url;img.alt='';img.width=72;img.height=54;img.loading='lazy';
     button.prepend(img);
    }).catch(()=>{});
   });
   cursor=typeof result.nextCursor==='string'&&result.nextCursor.length<=1024?result.nextCursor:null;
   next.hidden=!cursor;
   tell(choices.children.length?'':'market.store.marketing.noPhotos');
   render();
  }catch{
   if(pending===controller)tell('market.store.marketing.noPhotos');
  }finally{
   if(pending===controller)browse.disabled=false;
  }
 }
 const first=()=>page(),more=()=>cursor&&page(cursor);
 browse.addEventListener('click',first);next.addEventListener('click',more);
 nameOn.addEventListener('change',render);contactOn.addEventListener('change',render);
 function restore(value){
  clearChoices();
  const current=marketingConsent(value)??empty();
  nameOn.checked=current.ownerName!==null;name.value=current.ownerName??'';
  contactOn.checked=current.contact!==null;type.value=current.contact?.type??'mobile';number.value=current.contact?.number??'';
  photos=current.photos;statusKey='';render();
 }
 restore(null);
 return Object.freeze({
  restore,render,
  read(){return marketingConsent({ownerName:nameOn.checked?name.value.trim():null,
   contact:contactOn.checked?{type:type.value,number:number.value.trim()}:null,photos});},
  destroy(){
   restore(null);panel.hidden=true;
   browse.removeEventListener('click',first);next.removeEventListener('click',more);
   nameOn.removeEventListener('change',render);contactOn.removeEventListener('change',render);
  }
 });
}
