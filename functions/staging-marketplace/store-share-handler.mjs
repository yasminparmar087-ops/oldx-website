import {marketingConsent} from '../../features/stores/marketing-consent.mjs';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import sharp from 'sharp';
import QRCode from 'qrcode';
import english from '../../features/i18n/catalogs/en.mjs';
import gujarati from '../../features/i18n/catalogs/gu.mjs';
import hindi from '../../features/i18n/catalogs/hi.mjs';
import {projectMarketplacePublicResponse} from '../../features/marketplace/public-read-client.mjs';
import {wrapCardText} from '../../features/stores/preview-card.mjs';
import {publicStoreSharePath} from '../../features/stores/preview-share.mjs';

const catalogs={en:english,gu:gujarati,hi:hindi};
const size={width:1200,height:630};
const logoUrl=new URL('../../features/stores/bajuto-logo.png',import.meta.url);
const fonts=['Noto Sans','Noto Sans Gujarati','Noto Sans Devanagari'].map(family=>({
 family,fontfile:fileURLToPath(new URL('./store-share-fonts/'+family.replaceAll(' ','')+'-Regular.ttf',import.meta.url))
}));
let fontRegistration;
const headers={'Cache-Control':'private, no-store, max-age=0','X-Content-Type-Options':'nosniff',
 'Referrer-Policy':'no-referrer',"Content-Security-Policy":"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"};
const escape=value=>value.replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const positive=value=>Number.isSafeInteger(value)&&value>0;
const mime={'image/jpeg':'jpeg','image/png':'png','image/webp':'webp'};
const mediaId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{20,80}$/.test(value);
const clean=(value,max)=>wrapCardText(value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,' ').replace(/\s+/gu,' ').trim(),max)[0]??'';
function cardLines(value,width,maxLines){
 if(!value)return [];
 const lines=[];
 let line='';
 for(const word of value.split(' ')){
  const next=line?line+' '+word:word;
  if(wrapCardText(next,width).length===1){line=next;continue;}
  if(line)lines.push(line);
  const pieces=wrapCardText(word,width);
  line=pieces.pop();
  lines.push(...pieces);
 }
 if(line)lines.push(line);
 return lines.slice(0,maxLines);
}
function approvedOrigin(value){
 try{const origin=new URL(value);return origin.protocol==='https:'&&origin.origin===value?value:null;}catch{return null;}
}
function labels(store,catalog=english){
 const categoryKey='store.category.'+store.category;
 return {name:clean(store.name,80),category:Object.hasOwn(catalog,categoryKey)?catalog[categoryKey]:clean(store.category,40),
  location:clean(store.locationLabel,85),description:clean(store.description,130)};
}
function html(store,canonical,photo,origin){
 const {name,category,location,description}=labels(store);
 const title=name+' | Bajuto';
 const summary=[category,location,description,'Browse this Store on Bajuto.'].filter(Boolean).join(' · ');
 const og=(key,value)=>`<meta property="og:${key}" content="${escape(value)}">`;
 const twitter=(key,value)=>`<meta name="twitter:${key}" content="${escape(value)}">`;
 const imageTags=photo?og('image',photo)+og('image:type','image/jpeg')+og('image:width',String(size.width))+
  og('image:height',String(size.height))+og('image:alt',name+' Store photo · Bajuto')+twitter('image',photo):'';
 const browse=origin+'/#store-'+store.id;
 return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)}</title><link rel="canonical" href="${escape(canonical)}"><meta name="description" content="${escape(summary)}">${og('type','website')}${og('site_name','Bajuto')}${og('title',title)}${og('description',summary)}${og('url',canonical)}${imageTags}${twitter('card',photo?'summary_large_image':'summary')}${twitter('title',title)}${twitter('description',summary)}<style>body{margin:0;background:#f5f8fb;color:#102a43;font:1rem system-ui,sans-serif}main{box-sizing:border-box;max-width:42rem;margin:2rem auto;padding:1.25rem;overflow-wrap:anywhere}img{display:block;width:100%;height:auto;border-radius:12px}a{display:inline-flex;align-items:center;min-height:44px;padding:0 1rem;border-radius:8px;background:#102a43;color:white}a:focus-visible{outline:3px solid #f97316;outline-offset:3px}</style></head><body><main>${photo?`<img src="${escape(photo)}" width="1200" height="630" alt="${escape(name+' Store photo')}">`:''}<h1>${escape(name)}</h1><p>${escape([category,location].filter(Boolean).join(' · '))}</p><p>${escape(description)}</p><a href="${escape(browse)}">Browse on Bajuto</a></main></body></html>`;
}

async function decodePhoto(bytes,type,width,height){
 const source=sharp(bytes,{limitInputPixels:16_000_000,failOn:'error'});
 const metadata=await source.metadata();
 if(metadata.format!==mime[type]||(metadata.pages??1)!==1)throw Error('Invalid photo');
 return source.rotate().resize(width,height,{fit:'cover',position:'attention'}).toBuffer();
}
async function storeImage(store,bytes,type,cardUrl,marketing,products,locale){
 const catalog=catalogs[locale]??english;
 const photo=await decodePhoto(bytes,type,576,630);
 const gallery=await Promise.all((products??[]).map(async({bytes,type},index)=>({
  input:await decodePhoto(bytes,type,176,118),left:16+188*index,top:496
 })));
 const logo=await sharp(await readFile(logoUrl)).resize(220,165,{fit:'contain',background:'#ffffff'}).png().toBuffer();
 const {name,category,location}=labels(store,catalog);
 const rows=[
  ...cardLines(name,20,3).map((value,i)=>({value,top:210+i*55,points:40,color:'#102a43'})),
  {value:clean(category,32),top:389,points:25,color:'#0f766e'},
  ...cardLines(location,32,2).map((value,i)=>({value,top:443+i*36,points:23,color:'#334e68',width:cardUrl?354:520})),
  ...(marketing?.ownerName?[{value:marketing.ownerName,top:94,points:22,color:'#334e68',left:865,width:300}]:[]),
  ...(marketing?.contact?[{value:(marketing.contact.type==='whatsapp'?'WhatsApp':catalog['market.store.marketing.mobile'])+' '+marketing.contact.number,
   top:134,points:18,color:'#0f766e',left:865,width:300}]:[]),
  ...(cardUrl?[
   {value:catalog['market.store.marketing.scan'],top:521,points:22,color:'#102a43'},
   {value:cardUrl,top:561,points:17,color:'#334e68',width:354}
  ]:[{value:'Browse on Bajuto',top:552,points:25,color:'#102a43'}])
 ];
 // Register all three local families before a mixed-script line requests fallback.
 fontRegistration??=Promise.all(fonts.map(({family,fontfile})=>
  sharp({text:{text:'A',font:family+' 12',fontfile}}).png().toBuffer()));
 await fontRegistration;
 const text=await Promise.all(rows.filter(row=>row.value).map(async({value,top,points,color,width=520,left=632})=>{
  const [latin,gujarati,hindi]=fonts,selected=/\p{Script=Gujarati}/u.test(value)?gujarati:/\p{Script=Devanagari}/u.test(value)?hindi:latin;
  const input=await sharp({text:{text:`<span foreground="${color}">${escape(value)}</span>`,
   font:`${selected.family},Noto Sans,Noto Sans Gujarati,Noto Sans Devanagari ${points}`,fontfile:selected.fontfile,rgba:true}})
   .resize({width,height:48,fit:'inside',withoutEnlargement:true}).png().toBuffer();
  return {input,left,top};
 }));
 // Re-encode the raster composite without copying source EXIF, ICC or other metadata.
 const qr=cardUrl?await QRCode.toBuffer(cardUrl,{errorCorrectionLevel:'M',width:152,margin:4}):null;
 const image=sharp({create:{...size,channels:3,background:'#ffffff'}})
  .composite([{input:photo,left:0,top:0},{input:logo,left:615,top:23},
   {input:{create:{width:624,height:9,channels:3,background:'#f97316'}},left:576,top:0},...text,...gallery,
   ...(qr?[{input:qr,left:1028,top:478}]:[])]);
 return (qr?image.png():image.jpeg({quality:85,mozjpeg:true})).toBuffer();
}

// Source-only mount for the existing website host. Inject the rate-limited public
// Marketplace runtime and the existing approved Marketplace media ports.
export function createStoreShareFetchHandler({enabled=false,marketingCardEnabled=false,canonicalOrigin,publicRuntime,media}={}){
 const origin=approvedOrigin(canonicalOrigin);
 const ready=enabled===true&&origin&&typeof publicRuntime?.handle==='function'&&
  typeof media?.publicManifest==='function'&&typeof media?.publicBytes?.read==='function';
 const unavailable=(status=503)=>new Response(null,{status,headers:{...headers,'X-Robots-Tag':'noindex'}});
 async function detail(id,context){
  const input={kind:'store',id};
  const result=await publicRuntime.handle('/api/staging/marketplace/detail',{
   method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(input)
  },context);
  if(result?.status!==200)return {status:[404,429].includes(result?.status)?result.status:503};
  const store=projectMarketplacePublicResponse('detail',input,result.body)?.profile;
  return store?{store,status:200}:{status:503};
 }
 async function manifest(scope,context,selection){
  const result=await media.publicManifest(scope,context);
  const photo=Array.isArray(result?.photos)?selection
   ?result.photos.find(value=>value?.imageId===selection.imageId&&value.version===selection.version):result.photos[0]:null;
  if(result?.ok!==true||result.parentId!==scope.parentId||result.parentRevision!==scope.expectedParentRevision||
     !positive(result.photoRevision)||!Array.isArray(result.photos)||(selection?result.photos.length>6||result.photoRevision!==selection.photoRevision:result.photos.length!==1)||
     !mediaId(photo?.imageId)||typeof photo.derivativeId!=='string'||!/^[A-Za-z0-9_-]{1,100}$/.test(photo.derivativeId)||
     !positive(photo.version))return null;
  return {photoRevision:result.photoRevision,imageId:photo.imageId,derivativeId:photo.derivativeId,version:photo.version};
 }
 async function marketingCard(store,context){
  if(typeof publicRuntime.readMarketingCard!=='function')return marketingConsent({ownerName:null,contact:null,photos:[]});
  const result=await publicRuntime.readMarketingCard({id:store.id,revision:store.revision},context);
  return result?.ok===true?marketingConsent(result.marketing):null;
 }
 async function photoBytes(scope,photo,context){
  const result=await media.publicBytes.read({...scope,expectedPhotoRevision:photo.photoRevision,imageId:photo.imageId},context);
  const type=result?.headers?.['Content-Type'];
  return result?.ok===true&&Object.hasOwn(mime,type)&&result.bytes instanceof Uint8Array&&
   result.bytes.length>0&&result.bytes.length<=3*1024*1024?{bytes:result.bytes,type}:null;
 }
 return Object.freeze({async fetch(request){
  if(!ready)return unavailable();
  if(!(request instanceof Request))return unavailable(400);
  const url=new URL(request.url),match=/^\/stores\/([A-Za-z0-9_-]{1,100})(?:\/(?:preview-([1-9]\d{0,15})-([1-9]\d{0,15})\.jpg|card-([1-9]\d{0,15})(?:-(gu|hi))?\.png))?$/.exec(url.pathname);
  const card=Boolean(match?.[4]);
  // Social apps may append click tracking to the landing URL. Never forward it
  // or include it in canonical metadata, image requests or the storefront link.
  if(!match||url.origin!==origin||((match[2]||card)&&url.search)||(card&&marketingCardEnabled!==true))return unavailable(404);
  if(!['GET','HEAD'].includes(request.method))return new Response(null,{status:405,headers:{...headers,Allow:'GET, HEAD'}});
  const [,id,socialRevision,requestedPhoto,cardRevision,locale]=match,head=request.method==='HEAD';
  const requestedStore=cardRevision||socialRevision;
  const signal=AbortSignal.any([request.signal,AbortSignal.timeout(5000)]),context={signal};
  const checkpoint=()=>signal.throwIfAborted();
  let abort;
  const cancelled=new Promise((_,reject)=>{
   abort=()=>reject(Error('Cancelled'));
   signal.addEventListener('abort',abort,{once:true});
  });
  cancelled.catch(()=>{});
  const withinDeadline=work=>{checkpoint();return Promise.race([work(),cancelled]);};
  try{
   const {store,status}=await withinDeadline(()=>detail(id,context));
   checkpoint();
   if(!store)return unavailable(status);
   if(requestedStore&&Number(requestedStore)!==store.revision)return unavailable(404);
   const canonical=origin+publicStoreSharePath(id),scope={kind:'store',parentId:id,expectedParentRevision:store.revision};
   const photo=await withinDeadline(()=>manifest(scope,context));
   checkpoint();
   if(!requestedStore){
    const image=photo?canonical+'/preview-'+store.revision+'-'+photo.photoRevision+'.jpg':null;
    return new Response(head?null:html(store,canonical,image,origin),{headers:{...headers,'Content-Type':'text/html; charset=utf-8'}});
   }
   if(!photo||(!card&&Number(requestedPhoto)!==photo.photoRevision))return unavailable(404);
   const primary=await withinDeadline(()=>photoBytes(scope,photo,context));
   if(!primary)return unavailable(404);
   const marketing=card?await withinDeadline(()=>marketingCard(store,context)):null;
   if(card&&!marketing)return unavailable(404);
   const gallery=(await withinDeadline(()=>Promise.all((marketing?.photos??[]).map(async item=>{
    const scope={kind:'product',parentId:item.productId,expectedParentRevision:item.productRevision};
    const approved=await manifest(scope,context,item);
    if(!approved)return null;
    const data=await photoBytes(scope,approved,context);
    return data?{...data,scope,approved,item}:null;
   })))).filter(Boolean);
   const image=head?null:await withinDeadline(()=>storeImage(store,primary.bytes,primary.type,card?canonical:null,marketing,gallery,locale));
   // Recheck media and the current owner consent after raster work.
   const fresh=await withinDeadline(()=>manifest(scope,context));
   if(JSON.stringify(fresh)!==JSON.stringify(photo))return unavailable(404);
   if(card){
    const matches=await withinDeadline(()=>Promise.all(gallery.map(async({scope,item,approved})=>
     JSON.stringify(await manifest(scope,context,item))===JSON.stringify(approved))));
    if(!matches.every(Boolean))return unavailable(404);
    const current=await withinDeadline(()=>marketingCard(store,context));
    if(JSON.stringify(current)!==JSON.stringify(marketing))return unavailable(404);
   }
   checkpoint();
   const download=card?{'Content-Disposition':'attachment; filename="bajuto-store-'+id+'.png"','X-Robots-Tag':'noindex'}:{};
   return new Response(image,{headers:{...headers,...download,'Content-Type':card?'image/png':'image/jpeg'}});
  }catch{return unavailable();}
  finally{signal.removeEventListener('abort',abort);}
 }});
}
