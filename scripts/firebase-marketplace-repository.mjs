import {marketingConsent,marketingContact,retainedMarketing} from '../features/stores/marketing-consent.mjs';
import {createStagingPublicQuerySdk} from './staging-public-query-sdk.mjs';
import {requireStagingMarketplaceBinding} from './staging-marketplace-context.mjs';
import {createHash,randomUUID} from 'node:crypto';
import {runVerifiedOperation} from './verified-operation.mjs';
import {privacyRestricted,isolatedFirestoreContext,safeId,copyRecord,isolatedTransactionCheck} from './isolated-firestore-context.mjs';
import {preparePhotoReferences} from './photo-reference-contract.mjs';
import {STORE_CATEGORY_IDS} from '../features/stores/store-catalogue.mjs';
const roles=['actors','privateRecords','publicViews','owners','generations','receipts','audits'];
export const MARKETPLACE_TEST_SCHEMA=Object.freeze(Object.fromEntries(roles.map(k=>[k,'testOldxMarket'+k[0].toUpperCase()+k.slice(1)])));
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex'),integer=v=>Number.isSafeInteger(v)&&v>=0,fail=code=>({ok:false,code});
function locationSelection(kind,value){
 const selection=copyRecord(value,Object.hasOwn(value??{},'exact')?['destinationId','exact']:['destinationId']);
 if(!selection||!safeId(selection.destinationId)||
    Object.hasOwn(selection,'exact')&&typeof selection.exact!=='boolean'||
    kind==='store'&&selection.exact!==true)return null;
 return {destinationId:selection.destinationId,exact:selection.exact===true};
}
// Bind only reviewed, server-owned records. No seller-provided coordinates,
// geocoding, legacy private-address lookup or new collection is used here.
export function createReviewedPublicDestinationResolver(entries){
 if(!Array.isArray(entries))throw Error('Public destinations unavailable');
 const approved=new Map();
 for(const entry of entries){
  const row=copyRecord(entry,['kind','id','ownerUid','destinationId','type','latitudeE6','longitudeE6']);
  if(!row||!['product','store'].includes(row.kind)||![row.id,row.ownerUid,row.destinationId].every(safeId)||
     !(row.kind==='product'?['public-area','public-pickup'].includes(row.type):row.type==='store-entrance')||
     !Number.isInteger(row.latitudeE6)||Math.abs(row.latitudeE6)>90000000||
     !Number.isInteger(row.longitudeE6)||Math.abs(row.longitudeE6)>180000000||
     row.latitudeE6===0&&row.longitudeE6===0)throw Error('Invalid reviewed public destination');
  const {kind,id,ownerUid,destinationId,type,latitudeE6,longitudeE6}=row;
  const key=JSON.stringify([kind,id,ownerUid,destinationId]);
  if(approved.has(key))throw Error('Duplicate reviewed public destination');
  approved.set(key,Object.freeze({type,latitudeE6,longitudeE6}));
 }
 return (_transaction,{kind,id,ownerUid,destinationId})=>
  approved.get(JSON.stringify([kind,id,ownerUid,destinationId]))??null;
}
// Immutable reviewed facts supplied by the trusted host after verifying that
// the named Store owner controls or is authorized to publish the business line.
export function createReviewedMarketingContactResolver(entries){
 if(!Array.isArray(entries))throw Error('Business contact evidence unavailable');
 const approved=new Set();
 for(const entry of entries){
  const row=copyRecord(entry,['storeId','ownerUid','type','number']);
  if(!row||!safeId(row.storeId)||!safeId(row.ownerUid)||!marketingContact({type:row.type,number:row.number}))
   throw Error('Invalid business contact evidence');
  approved.add(JSON.stringify([row.storeId,row.ownerUid,row.type,row.number]));
 }
 return (_transaction,{storeId,ownerUid,type,number})=>approved.has(JSON.stringify([storeId,ownerUid,type,number]));
}
const text=(v,max,multiline=false)=>typeof v==='string'&&v.length<=max&&v.trim().length>0&&!(multiline?/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u:/[<>\u0000-\u001f\u007f]/u).test(v);
function inspectProfile(kind,input){
 const keys=kind==='product'?['title','description','category','locationLabel','basePrice','isSold','storeId','photos']:['name','description','category','locationLabel','photos',...(Object.hasOwn(input??{},'categories')?['categories']:[])];
 if(Object.hasOwn(input??{},'locationConsent'))keys.push('locationConsent');
 if(kind==='store'&&Object.hasOwn(input??{},'marketing'))keys.push('marketing');
 const p=copyRecord(input,keys);
 if(p&&Object.hasOwn(p,'marketing')){
  p.marketing=marketingConsent(p.marketing);
  if(!p.marketing)return null;
 }
 if(p&&Object.hasOwn(p,'locationConsent')&&p.locationConsent!==null){
  const selection=locationSelection(kind,p.locationConsent);
  if(!selection)return null;
  p.locationConsent=selection;
 }
 if(p&&kind==='store'&&Object.hasOwn(p,'categories')&&(!Array.isArray(p.categories)||p.categories.length<1||p.categories.length>12||new Set(p.categories).size!==p.categories.length||p.categories[0]!==p.category||p.categories.some(v=>!STORE_CATEGORY_IDS.includes(v))))return null;
 if(!p||!text(p[kind==='product'?'title':'name'],120)||!text(p.description,5000,true)||!text(p.locationLabel,160)||!STORE_CATEGORY_IDS.includes(p.category)||!preparePhotoReferences(kind,p.photos).ok||kind==='product'&&(!Number.isFinite(p.basePrice)||p.basePrice<0||p.basePrice>1e9||typeof p.isSold!=='boolean'||p.storeId!==null&&!safeId(p.storeId))||Buffer.byteLength(JSON.stringify(p))>700000)return null;
 return structuredClone(p);
}
// Admin SELECT and document reads may order map fields differently. Compare
// the complete validated public field/value set, preserving array ordering.
const publicIdentity=p=>JSON.stringify(Object.keys(p??{}).sort().map(key=>[key,p[key]]));
function publicProfile(kind,id,profile,revision){const {photos,locationConsent,marketing,...fields}=profile;return {id,kind,revision,...fields};}
// Shared transaction/query core; separate constructors enforce demo or staging scope.
// No legacy collection access, browser import, app initialization or Production mode.
function marketplaceCore({sdk,authenticate,mandatoryPhotos=false,photoPolicy,atomicPhotos,draftPhotos,resolvePublicDestination,resolveMarketingContact,readMarketingManifest,guardTransaction,allocateId=randomUUID,readCursor,issueCursor,timeoutMs=5000,now=Date.now}={}, {db,collections:c}){
 if(draftPhotos&&Object.keys(c).some(k=>draftPhotos.marketplaceCollections?.[k]!==c[k]))throw Error('Draft media parent mapping mismatch');
 if(atomicPhotos&&Object.keys(c).some(k=>atomicPhotos.marketplaceCollections?.[k]!==c[k]))throw new Error('Atomic media parent mapping mismatch');
 const ref=(role,key)=>{if(!safeId(key))throw new Error('Invalid record identity');return sdk.doc(db,c[role],key);},recordKey=(kind,id)=>kind+'_'+id;
 const check=context=>isolatedTransactionCheck(context.signal,context.deadlineAt,now);
 async function read(raw,reference){const snap=await raw.get(reference);if(!snap.exists())return null;const {committedAt,...data}=snap.data();return data;}
 async function currentPublic(raw,row,sharedRead=reference=>read(raw,reference)){
  if(!row||(Object.hasOwn(row,'locationConsent')||Object.hasOwn(row,'marketing'))||!['product','store'].includes(row.kind)||!safeId(row.id)||!integer(row.revision)||!inspectProfile(row.kind,{...Object.fromEntries(Object.entries(row).filter(([k])=>!['id','kind','revision'].includes(k))),photos:[]}))throw new Error('Invalid public projection');
  const stored=await read(raw,ref('privateRecords',recordKey(row.kind,row.id)));if(!stored||stored.id!==row.id||stored.kind!==row.kind||stored.published!==true||stored.archived===true||stored.publicationRevision!==row.revision||publicIdentity(stored.publicProfile)!==publicIdentity(row)||!safeId(stored.ownerUid))throw new Error('Withdrawn public record');
  const actor=await sharedRead(ref('actors',stored.ownerUid));if(actor?.uid!==stored.ownerUid||actor.suspended!==false||privacyRestricted(actor)||actor.canWrite!==true)throw new Error('Inactive seller');
  if(row.kind==='product'&&row.storeId!==null){const shop=await sharedRead(ref('privateRecords',recordKey('store',row.storeId)));if(!shop||shop.ownerUid!==stored.ownerUid||shop.published!==true)throw new Error('Withdrawn or foreign Store');}
  return stored;
 }
 async function marketingProduct(raw,storeId,ownerUid,photo){
  const view=await read(raw,ref('publicViews',recordKey('product',photo.productId)));
  const product=await read(raw,ref('privateRecords',recordKey('product',photo.productId)));
  return view?.kind==='product'&&view.id===photo.productId&&view.storeId===storeId&&view.revision===photo.productRevision&&
   product?.kind==='product'&&product.id===photo.productId&&product.ownerUid===ownerUid&&product.published===true&&
   product.archived!==true&&product.publicationRevision===view.revision&&publicIdentity(product.publicProfile)===publicIdentity(view);
 }
 const checkContact=async(raw,storeId,ownerUid,contact)=>typeof resolveMarketingContact==='function'&&
  await resolveMarketingContact(raw,{storeId,ownerUid,...contact})===true;
 async function checkPhoto(photo,context){
  if(typeof readMarketingManifest!=='function')return false;
  const manifest=await readMarketingManifest({kind:'product',parentId:photo.productId,expectedParentRevision:photo.productRevision},{signal:context.signal});
  return manifest?.ok===true&&manifest.parentId===photo.productId&&manifest.parentRevision===photo.productRevision&&
   manifest.photoRevision===photo.photoRevision&&Array.isArray(manifest.photos)&&manifest.photos.length<=6&&
   manifest.photos.some(row=>row.imageId===photo.imageId&&row.version===photo.version);
 }
 async function locationPoint(raw,{kind,id,ownerUid,selection}){
  const consent=locationSelection(kind,selection);
  if(!consent||typeof resolvePublicDestination!=='function')return null;
  const point=copyRecord(await resolvePublicDestination(raw,{kind,id,ownerUid,destinationId:consent.destinationId}),
   ['type','latitudeE6','longitudeE6']);
  if(!point||!(kind==='product'
   ?consent.exact?point.type==='public-pickup':['public-area','public-pickup'].includes(point.type)
   :point.type==='store-entrance'))return null;
  let {latitudeE6,longitudeE6}=point;
  if(!Number.isInteger(latitudeE6)||Math.abs(latitudeE6)>90000000||
     !Number.isInteger(longitudeE6)||Math.abs(longitudeE6)>180000000)return null;
  if(!consent.exact){
   latitudeE6=Math.round(latitudeE6/10000)*10000||0;
   longitudeE6=Math.round(longitudeE6/10000)*10000||0;
  }
  if(latitudeE6===0&&longitudeE6===0)return null;
  return {precision:consent.exact?'exact':'approximate',latitudeE6,longitudeE6};
 }
 async function bounded(work,options={}){return runVerifiedOperation({authenticate:()=>({uid:'public-read'}),credential:null,signal:options.signal,timeoutMs,now,run:work});}
 return Object.freeze({
  async owner(request,{credential,signal}={}){
   const input=copyRecord(request,['kind','id','requestId']);if(!input||!['product','store'].includes(input.kind)||input.id!==null&&!safeId(input.id)||input.requestId!==null&&!safeId(input.requestId)||input.kind==='product'&&input.id===null&&input.requestId===null)return fail('INVALID_REQUEST');
   return runVerifiedOperation({authenticate,credential,signal,timeoutMs,now,run:context=>sdk.runTransaction(db,async raw=>{
    check(context);const actor=await read(raw,ref('actors',context.actorUid));if(actor?.uid!==context.actorUid||privacyRestricted(actor)||actor.canWrite!==true||actor.suspended!==false)return fail('DENIED');
    let id=input.id,receipt=null;if(input.requestId!==null){const key=hash([context.actorUid,input.kind,input.requestId]),r=await read(raw,ref('receipts',key)),a=await read(raw,ref('audits',key));if(!r)return fail('RECEIPT_UNKNOWN');if(r.actorUid!==context.actorUid||!safeId(r.id)||id!==null&&r.id!==id||a?.requestKey!==key||a.actorUid!==context.actorUid||a.id!==r.id||a.kind!==input.kind||a.toRevision!==r.revision)return fail('DENIED');id=r.id;receipt={requestId:input.requestId,revision:r.revision,status:'committed'};}
    if(input.kind==='store'){const binding=await read(raw,ref('owners',hash(['store',context.actorUid])));if(binding?.ownerUid!==context.actorUid||!safeId(binding.id)||id!==null&&id!==binding.id)return fail('DENIED');id=binding.id;}
    if(!safeId(id))return fail('DENIED');const stored=await read(raw,ref('privateRecords',recordKey(input.kind,id))),profile=inspectProfile(input.kind,stored?.profile);
    if(!stored||stored.ownerUid!==context.actorUid||stored.id!==id||stored.kind!==input.kind||stored.archived===true||!integer(stored.revision)||stored.revision<1||!profile||typeof stored.published!=='boolean'||!integer(stored.publicationRevision)||stored.publicationRevision>stored.revision||receipt&&(!integer(receipt.revision)||receipt.revision<1||receipt.revision>stored.revision))return fail('DENIED');check(context);
    return {ok:true,id,revision:stored.revision,profile,published:stored.published,publicationRevision:stored.publicationRevision,receipt};
   },{maxAttempts:3})});
  },
  async save(kind,request,{credential,signal}={}){
   const input=copyRecord(request,['requestId','id','expectedRevision','publication','profile']),profile=inspectProfile(kind,input?.profile);
   if(!['product','store'].includes(kind)||!input||!profile||!safeId(input.requestId)||input.id!==null&&!safeId(input.id)||!integer(input.expectedRevision)||input.expectedRevision===Number.MAX_SAFE_INTEGER||!['draft','publish','withdraw'].includes(input.publication))return fail('INVALID_REQUEST');
   input.profile=profile;
   return runVerifiedOperation({authenticate,credential,signal,timeoutMs,now,run:async context=>{
    const fingerprint=hash([kind,input]),key=hash([context.actorUid,kind,input.requestId]);let expected;context.markMutationAttempted();
    const result=await sdk.runTransaction(db,async raw=>{
     check(context);if(guardTransaction&&await guardTransaction(raw,context.signal)!==true)return expected=fail('DENIED');
     const actor=await read(raw,ref('actors',context.actorUid));if(actor?.uid!==context.actorUid||privacyRestricted(actor)||actor.canWrite!==true||actor.suspended!==false||input.publication!=='draft'&&actor.canPublish!==true)return expected=fail('DENIED');
     const receipt=await read(raw,ref('receipts',key));if(receipt){const audit=await read(raw,ref('audits',key)),current=await read(raw,ref('privateRecords',recordKey(kind,receipt.id)));if(receipt.actorUid!==context.actorUid||receipt.fingerprint!==fingerprint||audit?.requestKey!==key||audit.actorUid!==context.actorUid||audit.id!==receipt.id||audit.toRevision!==receipt.revision||current?.ownerUid!==context.actorUid||current.revision<receipt.revision)return expected=fail('IDEMPOTENCY_CONFLICT');if(draftPhotos&&input.publication==='draft'&&await draftPhotos.verifyReplay(raw,{kind,parentId:receipt.id,actorUid:context.actorUid,requestKey:key,fingerprint,parentRevision:receipt.revision})!==true)return expected=fail('IDEMPOTENCY_CONFLICT');if(atomicPhotos&&input.publication!=='draft'&&(typeof atomicPhotos.verifyReplay!=='function'||await atomicPhotos.verifyReplay(raw,{kind,parentId:receipt.id,actorUid:context.actorUid,requestKey:key,fingerprint,parentRevision:receipt.revision,action:input.publication})!==true))return expected=fail('IDEMPOTENCY_CONFLICT');check(context);return expected={ok:true,status:'replayed',id:receipt.id,revision:receipt.revision,generation:receipt.generation};}
     const ownerKey=hash(['store',context.actorUid]),owner=kind==='store'?await read(raw,ref('owners',ownerKey)):null,id=input.id??allocateId();if(!safeId(id))return expected=fail('INVALID_REQUEST');
     const target=ref('privateRecords',recordKey(kind,id)),previous=await read(raw,target),generation=await read(raw,ref('generations','current'));
     if(!generation||!integer(generation.value)||generation.value===Number.MAX_SAFE_INTEGER)return expected=fail('CONFLICT');
     if(previous?previous.archived===true||previous.ownerUid!==context.actorUid||previous.kind!==kind||previous.id!==id:input.id!==null)return expected=fail('DENIED');
     if((previous?.revision??0)!==input.expectedRevision||!previous&&input.expectedRevision!==0||kind==='store'&&(owner?owner.ownerUid!==context.actorUid||owner.id!==id:previous!==null))return expected=fail('REVISION_CONFLICT');
     if(kind==='product'&&profile.storeId!==null){const shop=await read(raw,ref('privateRecords',recordKey('store',profile.storeId)));if(shop?.ownerUid!==context.actorUid||input.publication==='publish'&&shop.published!==true)return expected=fail('DENIED');}
     if(mandatoryPhotos&&input.publication==='publish'&&(!previous||typeof photoPolicy?.check!=='function'||await photoPolicy.check(raw,{kind,parentId:id,ownerUid:context.actorUid,parentRevision:previous.revision})!==true))return expected=fail('PHOTOS_REQUIRED');
     const revision=input.expectedRevision+1,published=input.publication==='publish'||input.publication==='draft'&&previous?.published===true,view=input.publication==='draft'?previous?.publicProfile??null:published?publicProfile(kind,id,profile,revision):null,nextGeneration=generation.value+(input.publication==='draft'?0:1);
     const selection=Object.hasOwn(profile,'locationConsent')?profile.locationConsent:
      input.publication==='draft'?previous?.profile?.locationConsent:undefined;
     const savedProfile=selection===undefined?{...profile}:{...profile,locationConsent:selection};
     const prior=marketingConsent(previous?.profile?.marketing);
     const marketing=profile.marketing??prior;
     const explicit=Object.hasOwn(profile,'marketing'),activePrevious=marketingConsent(previous?.publishedMarketing);
     if(kind==='store'&&marketing)savedProfile.marketing=input.publication==='withdraw'
      ?{ownerName:null,contact:null,photos:[]}:marketing;
     if(kind==='store'&&marketing&&explicit&&input.publication!=='withdraw'){
      // Existing stale choices may be removed or edited without being trapped by
      // their revoked proof. Only new choices demand admission at draft save.
      if(marketing.contact&&(input.publication==='publish'||JSON.stringify(prior?.contact)!==JSON.stringify(marketing.contact))&&
       !await checkContact(raw,id,context.actorUid,marketing.contact))return expected=fail('MARKETING_CONTACT_UNAVAILABLE');
      for(const photo of marketing.photos){
       if(input.publication==='draft'&&prior?.photos.some(row=>JSON.stringify(row)===JSON.stringify(photo)))continue;
       if(!await marketingProduct(raw,id,context.actorUid,photo)||!await checkPhoto(photo,context))
        return expected=fail('MARKETING_PHOTO_UNAVAILABLE');
      }
     }
     const publishedMarketing=kind==='store'&&published&&marketing
      ?input.publication==='publish'&&explicit?marketing:retainedMarketing(activePrevious,marketing):null;
     let publishedLocation=null;
     if(input.publication==='publish'&&selection){
      const point=await locationPoint(raw,{kind,id,ownerUid:context.actorUid,selection});
      if(!point)return expected=fail('INVALID_REQUEST');
      publishedLocation={revision,selection,...point};
     }else if(input.publication==='draft'&&published&&selection&&previous?.publishedLocation&&
      publicIdentity(selection)===publicIdentity(previous.publishedLocation.selection)){
      publishedLocation=previous.publishedLocation;
     }
     const stored={id,kind,ownerUid:context.actorUid,revision,profile:savedProfile,published,
      publicationRevision:view?.revision??0,publicProfile:view,...(publishedMarketing?{publishedMarketing}:{}),...(publishedLocation?{publishedLocation}:{})};
     check(context);
     let media=null;if(atomicPhotos&&input.publication!=='draft'){media=await atomicPhotos.prepare(raw,{kind,previous,next:stored,actorUid:context.actorUid,requestKey:key,fingerprint,action:input.publication});check(context);if(media?.ok!==true)return expected=fail(media?.code??'UNAVAILABLE');}
     let draft=null;if(draftPhotos&&input.publication==='draft'){draft=await draftPhotos.prepare(raw,{kind,previous,next:stored,actorUid:context.actorUid,requestKey:key,fingerprint,signal:context.signal});check(context);if(draft?.ok!==true)return expected=fail(draft?.code??'UNAVAILABLE');}
     draft?.commit();media?.commit();raw.set(target,{...stored,committedAt:sdk.serverTimestamp()});if(kind==='store'&&!owner)raw.set(ref('owners',ownerKey),{ownerUid:context.actorUid,id});
     if(input.publication!=='draft'){if(view)raw.set(ref('publicViews',recordKey(kind,id)),view);else raw.delete(ref('publicViews',recordKey(kind,id)));raw.set(ref('generations','current'),{value:nextGeneration});}
     raw.set(ref('receipts',key),{actorUid:context.actorUid,fingerprint,id,revision,generation:nextGeneration});raw.set(ref('audits',key),{requestKey:key,actorUid:context.actorUid,id,kind,fromRevision:input.expectedRevision,toRevision:revision,publication:input.publication,...(explicit?{marketingChanged:JSON.stringify(prior)!==JSON.stringify(marketing)}:{}),...(Object.hasOwn(profile,'locationConsent')?{locationConsentChanged:publicIdentity(previous?.profile?.locationConsent)!==publicIdentity(selection)}:{})});check(context);return expected={ok:true,status:'saved',id,revision,generation:nextGeneration};
    },{maxAttempts:3});if(JSON.stringify(expected)!==JSON.stringify(result))throw new Error('Invalid marketplace acknowledgement');return result;
   }});
  },
  async archive(kind,request,{credential,signal}={}){
   const input=copyRecord(request,['requestId','id','expectedRevision']);if(!['product','store'].includes(kind)||!input||!safeId(input.requestId)||!safeId(input.id)||!integer(input.expectedRevision)||input.expectedRevision===Number.MAX_SAFE_INTEGER)return fail('INVALID_REQUEST');
   return runVerifiedOperation({authenticate,credential,signal,timeoutMs,now,run:async context=>{const key=hash([context.actorUid,kind,'archive',input.requestId]),fingerprint=hash(input);context.markMutationAttempted();return sdk.runTransaction(db,async raw=>{
    check(context);if(guardTransaction&&await guardTransaction(raw,context.signal)!==true)return fail('DENIED');
    const actor=await read(raw,ref('actors',context.actorUid)),target=ref('privateRecords',recordKey(kind,input.id)),stored=await read(raw,target),receipt=await read(raw,ref('receipts',key)),audit=await read(raw,ref('audits',key)),generation=await read(raw,ref('generations','current'));
    if(actor?.uid!==context.actorUid||privacyRestricted(actor)||actor.canWrite!==true||actor.canPublish!==true||actor.suspended!==false||stored?.ownerUid!==context.actorUid||stored.id!==input.id||stored.kind!==kind)return fail('DENIED');
    if(receipt){if(receipt.actorUid!==context.actorUid||receipt.fingerprint!==fingerprint||receipt.id!==input.id||receipt.revision!==input.expectedRevision+1||audit?.requestKey!==key||audit.actorUid!==context.actorUid||audit.toRevision!==receipt.revision||stored.archived!==true||stored.revision<receipt.revision)return fail('IDEMPOTENCY_CONFLICT');if(atomicPhotos&&(typeof atomicPhotos.verifyReplay!=='function'||await atomicPhotos.verifyReplay(raw,{kind,parentId:input.id,actorUid:context.actorUid,requestKey:key,fingerprint,parentRevision:receipt.revision,action:'archive'})!==true))return fail('IDEMPOTENCY_CONFLICT');check(context);return {ok:true,status:'replayed',id:input.id,revision:receipt.revision,generation:receipt.generation};}
    if(audit||stored.archived===true||stored.revision!==input.expectedRevision||!generation||!integer(generation.value)||generation.value===Number.MAX_SAFE_INTEGER)return fail('REVISION_CONFLICT');const revision=stored.revision+1,next=generation.value+1;check(context);
    if(atomicPhotos){const media=await atomicPhotos.prepare(raw,{kind,previous:stored,next:{...stored,revision,published:false,publicProfile:null,publicationRevision:0,publishedLocation:null,archived:true},actorUid:context.actorUid,requestKey:key,fingerprint,action:'archive'});check(context);if(media?.ok!==true)return fail(media?.code??'UNAVAILABLE');media.commit();}
    raw.set(target,{...stored,revision,published:false,publicProfile:null,publicationRevision:0,publishedLocation:null,archived:true,committedAt:sdk.serverTimestamp()});raw.delete(ref('publicViews',recordKey(kind,input.id)));raw.set(ref('generations','current'),{value:next});raw.set(ref('receipts',key),{actorUid:context.actorUid,fingerprint,id:input.id,revision,generation:next});raw.set(ref('audits',key),{requestKey:key,actorUid:context.actorUid,id:input.id,kind,fromRevision:stored.revision,toRevision:revision,operation:'archive'});check(context);return {ok:true,status:'archived',id:input.id,revision,generation:next};
   },{maxAttempts:3});}});
  },
  async detail(request,{signal}={}){
   const forLocation=Object.hasOwn(request??{},'revision');
   const input=copyRecord(request,forLocation?['kind','id','revision']:['kind','id']);
   if(!input)return fail('INVALID_REQUEST');
   const {kind,id,revision}=input;
   if(!['product','store'].includes(kind)||!safeId(id)||
      forLocation&&(!integer(revision)||revision<1))return fail('INVALID_REQUEST');
   return bounded(async context=>sdk.runTransaction(db,async raw=>{
    const row=await read(raw,ref('publicViews',recordKey(kind,id)));check(context);
    if(!row||row.kind!==kind||row.id!==id||forLocation&&row.revision!==revision)return fail('UNAVAILABLE');
    const stored=await currentPublic(raw,row);check(context);
    if(!forLocation)return {ok:true,profile:row};
    const published=copyRecord(stored.publishedLocation,['revision','selection','precision','latitudeE6','longitudeE6']);
    if(!published||published.revision!==revision||
       publicIdentity(published.selection)!==publicIdentity(stored.profile?.locationConsent))return fail('UNAVAILABLE');
    const point=await locationPoint(raw,{kind,id,ownerUid:stored.ownerUid,selection:published.selection});check(context);
    if(!point||point.precision!==published.precision||point.latitudeE6!==published.latitudeE6||
       point.longitudeE6!==published.longitudeE6)return fail('UNAVAILABLE');
    return {ok:true,location:{kind,id,revision,...point}};
   },{maxAttempts:3}),{signal});
  },
  async marketingCard(request,{signal}={}){
   const input=copyRecord(request,['id','revision']);
   if(!input||!safeId(input.id)||!integer(input.revision)||input.revision<1)return fail('INVALID_REQUEST');
   return bounded(context=>sdk.runTransaction(db,async raw=>{
    const row=await read(raw,ref('publicViews',recordKey('store',input.id)));
    if(row?.kind!=='store'||row.id!==input.id||row.revision!==input.revision)return fail('UNAVAILABLE');
    const store=await currentPublic(raw,row);
    const active=marketingConsent(store.publishedMarketing);
    const current=marketingConsent(store.profile?.marketing);
    if(!active||!current)return {ok:true,marketing:retainedMarketing(null,null)};
    const marketing=retainedMarketing(active,current);
    if(marketing.contact&&!await checkContact(raw,input.id,store.ownerUid,marketing.contact))marketing.contact=null;
    const photos=[];
    for(const photo of marketing.photos)if(await marketingProduct(raw,input.id,store.ownerUid,photo))photos.push(photo);
    check(context);
    return {ok:true,marketing:{...marketing,photos}};
   },{maxAttempts:3}),{signal});
  },
  async list(request,{signal}={}){
   const input=copyRecord(request,['kind','limit','category','storeId','cursor']);if(!input||!['product','store'].includes(input.kind)||!Number.isInteger(input.limit)||input.limit<1||input.limit>24||input.category!==''&&!STORE_CATEGORY_IDS.includes(input.category)||input.storeId!==null&&(!safeId(input.storeId)||input.kind!=='product')||input.cursor!==null&&(typeof input.cursor!=='string'||input.cursor.length>1024)||![readCursor,issueCursor].every(f=>typeof f==='function'))return fail('INVALID_REQUEST');
   return bounded(async context=>{
    const initial=await sdk.getDocFromServer(ref('generations','current'));check(context);if(!initial.exists()||!integer(initial.data().value))return fail('UNAVAILABLE');const generation=initial.data().value,scope=JSON.stringify(['market-v1',input.kind,input.limit,input.category,input.storeId]);let after=null;
    if(input.cursor!==null){const cursor=copyRecord(await readCursor(input.cursor),['scope','publicationEpoch','after']);if(!cursor||cursor.scope!==scope||cursor.publicationEpoch!==generation||!safeId(cursor.after))return fail('CURSOR_INVALID');after=cursor.after;}
    const filters=[sdk.where('kind','==',input.kind),...(input.category?[input.kind==='store'?sdk.or(sdk.where('category','==',input.category),sdk.where('categories','array-contains',input.category)):sdk.where('category','==',input.category)]:[]),...(input.storeId?[sdk.where('storeId','==',input.storeId)]:[])];const constraints=[...(input.kind==='store'&&input.category?[sdk.and(...filters)]:filters),sdk.orderBy('id','asc'),...(after?[sdk.startAfter(after)]:[]),sdk.limit(input.limit+1)];const snapshot=await sdk.getDocsFromServer(sdk.query(sdk.collection(db,c.publicViews),...constraints));check(context);
    if(snapshot.metadata?.fromCache!==false||snapshot.metadata?.hasPendingWrites!==false||snapshot.docs.length>input.limit+1)return fail('UNAVAILABLE');const rows=snapshot.docs.map(d=>{const row=d.data();if(d.id!==recordKey(row.kind,row.id))throw new Error('Forged public identity');return row;});
    await sdk.runTransaction(db,async raw=>{const g=await read(raw,ref('generations','current'));if(g?.value!==generation)throw new Error('Stale marketplace page');const shared=new Map(),sharedRead=reference=>{if(!shared.has(reference.path))shared.set(reference.path,read(raw,reference));return shared.get(reference.path);};let previous=after;for(const row of rows){if(row.kind!==input.kind||!safeId(row.id)||!integer(row.revision)||previous!==null&&row.id<=previous||input.category&&!(row.kind==='store'?(row.categories??[row.category]).includes(input.category):row.category===input.category)||input.storeId&&row.storeId!==input.storeId)throw new Error('Invalid public page');previous=row.id;await currentPublic(raw,row,sharedRead);}check(context);},{maxAttempts:3});
    const items=rows.slice(0,input.limit),nextCursor=rows.length>input.limit?await issueCursor({scope,publicationEpoch:generation,after:items.at(-1).id}):null;check(context);if(nextCursor!==null&&(typeof nextCursor!=='string'||nextCursor.length<1||nextCursor.length>1024))return fail('UNAVAILABLE');const final=await sdk.getDocFromServer(ref('generations','current'));check(context);if(final.data()?.value!==generation)return fail('UNAVAILABLE');return {ok:true,items,nextCursor,publicationEpoch:generation};
   },{signal});
  }
 });
}

// Shared server DTO validation; does not initialize an SDK or read any document.
export const validateMarketplaceProfile=(kind,value)=>['product','store'].includes(kind)?inspectProfile(kind,value):null;

const disabledMarketplace=()=>Object.freeze(Object.fromEntries(['save','list','detail','archive','owner'].map(k=>[k,async()=>fail('UNAVAILABLE')])));
export function createIsolatedMarketplaceRepository(options={}){
 if(options.enabled!==true)return disabledMarketplace();
 return marketplaceCore(options,isolatedFirestoreContext({...options,roles}));
}
// Separate staging constructor. No public query API or automatic operational enablement.
export function createStagingMarketplaceRepository(options={}){
 if(options.enabled!==true)return disabledMarketplace();
 const binding=requireStagingMarketplaceBinding(options.binding);
 const core=marketplaceCore({...options,sdk:binding.sdk,mandatoryPhotos:true},binding);
 const atomicReady=typeof options.photoPolicy?.check==='function'&&typeof options.atomicPhotos?.prepare==='function'&&typeof options.atomicPhotos?.verifyReplay==='function';
 return Object.freeze({owner:core.owner,save(kind,request,context){
  if(request?.publication==='publish'&&(options.publicationEnabled!==true||!atomicReady)||request?.publication==='withdraw'&&!atomicReady)return Promise.resolve(fail('ENFORCEMENT_UNAVAILABLE'));
  return core.save(kind,request,context);
 },archive:(...args)=>atomicReady?core.archive(...args):Promise.resolve(fail('ENFORCEMENT_UNAVAILABLE'))});
}

// Separate default-disabled guest read port. Server validates publication/actor/
// Store ownership after bounded native SELECT; clients still have deny-all Rules.
export function createStagingMarketplacePublicRepository(options={}){
 if(options.enabled!==true)return Object.freeze({list:async()=>fail('UNAVAILABLE'),detail:async()=>fail('UNAVAILABLE')});
 const b=requireStagingMarketplaceBinding(options.binding),sdk=createStagingPublicQuerySdk({binding:b,Filter:options.Filter}),core=marketplaceCore({...options,sdk},b);
 // Future bounded synthetic source host can bind a single server-owned ID.
 // No collection query or foreign product read in that scoped mode.
 if(options.productScopeId!==undefined){
  const scoped=options.productScopeId;if(!safeId(scoped))throw Error('Product scope unavailable');
  return Object.freeze({
   detail(input,context){
    const r=copyRecord(input,Object.hasOwn(input??{},'revision')?['kind','id','revision']:['kind','id']);
    return r?.kind==='product'&&r.id===scoped?core.detail(r,context):Promise.resolve(fail('UNAVAILABLE'));
   },
   async list(input,context){
    const r=copyRecord(input,['kind','limit','category','storeId','cursor']);
    if(!r||r.kind!=='product'||!Number.isInteger(r.limit)||r.limit<1||r.limit>24||
     r.category!==''&&!STORE_CATEGORY_IDS.includes(r.category)||r.storeId!==null&&!safeId(r.storeId))return fail('INVALID_REQUEST');
    if(r.cursor!==null)return fail('CURSOR_INVALID');
    const found=await core.detail({kind:'product',id:scoped},context);
    if(found.ok!==true)return found.code==='UNAVAILABLE'?{ok:true,items:[],nextCursor:null,publicationEpoch:0}:found;
    const row=found.profile,match=(!r.category||row.category===r.category)&&(r.storeId===null||row.storeId===r.storeId);
    return {ok:true,items:match?[row]:[],nextCursor:null,publicationEpoch:row.revision};
   }
  });
 }
 return Object.freeze({list:core.list,detail:core.detail,marketingCard:core.marketingCard});
}
