import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import sharp from 'sharp';
import {createStoreShareFetchHandler} from '../../functions/staging-marketplace/store-share-handler.mjs';
import {createIsolatedMarketplaceRepository,createReviewedMarketingContactResolver,MARKETPLACE_TEST_SCHEMA as schema} from '../../scripts/firebase-marketplace-repository.mjs';
import {createMarketplacePublicHttp} from '../../scripts/marketplace-public-http.mjs';
import {createApprovedMediaByteDelivery} from '../../scripts/approved-media-byte-delivery.mjs';
import {marketingConsent} from '../../features/stores/marketing-consent.mjs';
import {fakeFirestoreSdk} from './fake-firestore-sdk.mjs';

const origin='https://bajuto.example',storeId='neighborhood-cycle-studio',productId='city-cycle';
const selection=index=>({productId,productRevision:1,photoRevision:5,imageId:'fixture_photo_id_000'+index,version:4});
const photos=[0,1,2].map(selection);
const contact={type:'whatsapp',number:'+12025550142'},ownerName='Mira Patel';
const blank={ownerName:null,contact:null,photos:[]};
const store={name:'Neighborhood Cycle Studio',description:'Synthetic storefront for card review',category:'bikes',locationLabel:'Ahmedabad',photos:[]};
const product={title:'City Cycle',description:'Synthetic listing',category:'bikes',locationLabel:'Ahmedabad',basePrice:2500,isSold:false,storeId,photos:[]};

async function fixture(){
 const db=fakeFirestoreSdk(), state={contact:true,approved:true,reads:[],afterRead:null};
 let id=storeId, actor='seller';
 for(const uid of ['seller','other'])db.seed(schema.actors,uid,{uid,canWrite:true,canPublish:true,suspended:false});
 db.seed(schema.generations,'current',{value:0});
 const contactProof=createReviewedMarketingContactResolver([{storeId,ownerUid:'seller',...contact}]);
 const storePhoto={imageId:'fixture_store_image_000',derivativeId:'store-derivative',version:1};
 const productPhotos=photos.map((photo,i)=>({imageId:photo.imageId,derivativeId:'product-'+i,version:photo.version}));
 const publicManifest=async scope=>{
  if(scope.kind==='product'&&(!state.approved||scope.parentId!==productId||scope.expectedParentRevision!==1))return {ok:false};
  const found=await repository.detail({kind:scope.kind,id:scope.parentId});
  return found.ok&&found.profile.revision===scope.expectedParentRevision
   ?{ok:true,parentId:scope.parentId,parentRevision:scope.expectedParentRevision,
    photoRevision:scope.kind==='product'?5:2,photos:scope.kind==='product'?productPhotos:[storePhoto]}
   :{ok:false};
 };
 // Admission needs the same manifest shape as delivery. The fixture keeps
 // publication evidence in-process while the fake SDK transaction is open.
 const readMarketingManifest=async scope=>state.approved&&scope.parentId===productId&&scope.expectedParentRevision===1
  ?{ok:true,parentId:productId,parentRevision:1,photoRevision:5,photos:productPhotos}:{ok:false};
 const repository=createIsolatedMarketplaceRepository({enabled:true,firestore:db.db,sdk:db.sdk,schema,authenticate:()=>({uid:actor}),
  allocateId:()=>id,resolveMarketingContact:(...args)=>state.contact&&contactProof(...args),readMarketingManifest});
 async function saveStore(requestId,expectedRevision,marketing,publication='publish'){
  return repository.save('store',{requestId,id:expectedRevision===0?null:storeId,expectedRevision,publication,
   profile:marketing===undefined?store:{...store,marketing}});
 }
 assert.equal((await saveStore('initial',0)).ok,true);
 id=productId;
 assert.equal((await repository.save('product',{requestId:'product',id:null,expectedRevision:0,publication:'publish',profile:product})).ok,true);
 const http=createMarketplacePublicHttp({enabled:true,repository,consumeRateLimit:()=>({allowed:true})});
 const asset=async (background,design)=>sharp(Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" width="600" height="650"><rect width="600" height="650" fill="'+background+'"/>'+design+'</svg>'
 )).png().toBuffer();
 const cycle='<circle cx="118" cy="415" r="76" fill="none" stroke="#182944" stroke-width="13"/><circle cx="382" cy="415" r="76" fill="none" stroke="#182944" stroke-width="13"/><path d="M118 415 L208 284 L270 415 Z M208 284 L340 303 L270 415 L382 415 L340 270 L380 270 M173 284 H227" fill="none" stroke="#e26230" stroke-width="17" stroke-linejoin="round" stroke-linecap="round"/>';
 const storefront='<rect y="430" width="600" height="220" fill="#c7a37b"/><rect x="33" y="122" width="534" height="356" rx="14" fill="#fff0d4"/><rect x="68" y="188" width="465" height="262" rx="8" fill="#c6e7e4"/><rect x="33" y="108" width="534" height="73" rx="10" fill="#106d69"/><path d="M33 180 H567 L579 230 H21 Z" fill="#e57745"/><path d="M302 232 V450 M70 275 H529" stroke="#f6faf2" stroke-width="10"/><g transform="translate(72,173) scale(.91,.62)">'+cycle+'</g>';
 const bytes=new Map([
  [storePhoto.derivativeId,await asset('#e5f2eb',storefront)],
  ...await Promise.all(productPhotos.map(async(item,index)=>[item.derivativeId,
   await asset(['#bbd9ce','#eddbb4','#d4d9eb'][index],'<g transform="translate(24,-40) scale(1.10)">'+cycle+'</g>')]))
 ]);
 const publicBytes=createApprovedMediaByteDelivery({enabled:true,consumeRateLimit:()=>({allowed:true}),
  contract:{publicPhotos:async({expectedPhotoRevision,...scope})=>{
   const manifest=await publicManifest(scope);
   return manifest.photoRevision===expectedPhotoRevision?manifest:{ok:false};
  }},readApprovedDerivative:async({derivativeId,version})=>{
   state.reads.push(derivativeId);
   await state.afterRead?.(derivativeId);
   return {derivativeId,version,contentType:'image/png',bytes:bytes.get(derivativeId)};
  }});
 const handler=createStoreShareFetchHandler({enabled:true,marketingCardEnabled:true,canonicalOrigin:origin,
  publicRuntime:{handle:(_path,request,context)=>http.handle('detail',request,context),readMarketingCard:http.readMarketingCard},
  media:{publicManifest,publicBytes}});
 return {repository,http,db,state,saveStore,as:value=>actor=value,
  fetch:(suffix='')=>handler.fetch(new Request(origin+'/stores/'+storeId+suffix))};
}

test('owner opt-ins stay out of public Store DTOs and can be edited or revoked independently',async()=>{
 const f=await fixture(), {http,saveStore,repository}=f;
 const opted={ownerName,contact,photos};
 assert.deepEqual((await http.readMarketingCard({id:storeId,revision:1})).marketing,blank);
 f.as('other');
 assert.equal((await saveStore('foreign-store',1,opted)).code,'DENIED');
 f.as('seller');
 assert.equal((await saveStore('unapproved-number',1,{...opted,contact:{...contact,number:'+12025550143'}})).code,'MARKETING_CONTACT_UNAVAILABLE');
 assert.equal((await saveStore('unapproved-photo',1,{...opted,photos:[{...photos[0],photoRevision:6}]})).code,'MARKETING_PHOTO_UNAVAILABLE');
 assert.equal((await saveStore('other-product',1,{...opted,photos:[{...photos[0],productId:'another-store-product'}]})).code,'MARKETING_PHOTO_UNAVAILABLE');
 assert.equal((await saveStore('too-many',1,{...opted,photos:[...photos,selection(3)]})).code,'INVALID_REQUEST');
 assert.equal(marketingConsent({...opted,ownerName:'someone@example.test'}),null);
 assert.equal((await saveStore('opt-in',1,opted,'draft')).ok,true);
 assert.deepEqual((await http.readMarketingCard({id:storeId,revision:1})).marketing,blank);
 assert.equal((await saveStore('confirm-publish',2,opted)).ok,true);
 assert.deepEqual((await http.readMarketingCard({id:storeId,revision:3})).marketing,opted);
 assert.ok(!('marketing' in (await repository.detail({kind:'store',id:storeId})).profile));
 assert.ok(!('marketing' in f.db.get(schema.publicViews,'store_'+storeId)));
 const owner=await repository.owner({kind:'store',id:null,requestId:null});
 assert.deepEqual(owner.profile.marketing,opted);
 const edited={ownerName:'M. Patel',contact:null,photos:photos.slice(0,1)};
 assert.equal((await saveStore('edit-and-revoke',3,edited,'draft')).ok,true);
 assert.deepEqual((await http.readMarketingCard({id:storeId,revision:3})).marketing,{...edited,ownerName:null});
 assert.equal((await saveStore('republish',4,edited)).ok,true);
 assert.deepEqual((await http.readMarketingCard({id:storeId,revision:5})).marketing,edited);
 assert.equal((await saveStore('withdraw',5,undefined,'withdraw')).ok,true);
 assert.equal((await http.readMarketingCard({id:storeId,revision:5})).ok,false);
});

test('card rendering uses current consent and released Product media only',async()=>{
 const {state,fetch,saveStore}=await fixture();
 const opted={ownerName,contact,photos};
 assert.equal((await saveStore('publish',1,opted)).ok,true);
 const social=await (await fetch()).text();
 assert.doesNotMatch(social,/Mira Patel|12025550142|fixture_photo_id/);
 const response=await fetch('/card-2.png');
 assert.equal(response.status,200);
 const preview=Buffer.from(await response.arrayBuffer());
 assert.deepEqual(state.reads,['store-derivative','product-0','product-1','product-2']);
 assert.equal((await sharp(preview).metadata()).format,'png');
 const rendered=await sharp(preview).extract({left:16,top:496,width:176,height:118}).stats();
 assert.ok(rendered.channels[0].stdev>10);
 if(process.env.BAJUTO_SYNTHETIC_CARD_OUTPUT)await writeFile(process.env.BAJUTO_SYNTHETIC_CARD_OUTPUT,preview);
 const localized=await fetch('/card-2-gu.png');
 assert.equal(localized.status,200);
 assert.notDeepEqual(Buffer.from(await localized.arrayBuffer()),preview);
 state.contact=false;
 state.approved=false;
 state.reads=[];
 const omitted=await fetch('/card-2.png');
 assert.equal(omitted.status,200);
 assert.notDeepEqual(Buffer.from(await omitted.arrayBuffer()),preview);
 assert.deepEqual(state.reads,['store-derivative']);
 state.approved=true;
 state.afterRead=derivative=>{if(derivative==='product-0')state.approved=false;};
 const revoked=await fetch('/card-2.png');
 assert.equal(revoked.status,200);
 const afterRevocation=Buffer.from(await revoked.arrayBuffer());
 assert.deepEqual(afterRevocation,Buffer.from(await (await fetch('/card-2.png')).arrayBuffer()));
 state.approved=true;
 state.afterRead=async derivative=>{
  if(derivative==='product-0')assert.equal((await saveStore('clear',2,blank,'draft')).ok,true);
 };
 const consentRace=await fetch('/card-2.png');
 assert.equal(consentRace.status,404);
 assert.equal(await consentRace.text(),'');
 state.afterRead=null;
 state.reads=[];
 const latest=await fetch('/card-2.png');
 assert.equal(latest.status,200);
 assert.deepEqual(state.reads,['store-derivative']);
});
