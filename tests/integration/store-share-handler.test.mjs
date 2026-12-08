import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import sharp from 'sharp';
import QRCode from 'qrcode';
import {createStoreShareFetchHandler} from '../../functions/staging-marketplace/store-share-handler.mjs';
import {createIsolatedMarketplaceRepository,MARKETPLACE_TEST_SCHEMA as schema} from '../../scripts/firebase-marketplace-repository.mjs';
import {createMarketplacePublicHttp} from '../../scripts/marketplace-public-http.mjs';
import {createApprovedMediaByteDelivery} from '../../scripts/approved-media-byte-delivery.mjs';
import {buildPublicStoreLink} from '../../features/stores/preview-share.mjs';
import {fakeFirestoreSdk} from './fake-firestore-sdk.mjs';

const origin='https://staging-shop.example',path='/stores/example-store',imageId='image_abcdefghijklmnopqrst';
const profile={name:'બજાર & दुकान Bikes',description:'Tools & repairs',category:'bikes',locationLabel:'અમદાવાદ · पुणे',
 photos:['data:image/jpeg;base64,YQ==']};
const request=(route=path,options)=>new Request(origin+route,options);
async function fixture({marketingCardEnabled=false}={}){
 const firestore=fakeFirestoreSdk();
 firestore.seed(schema.actors,'private-owner',{uid:'private-owner',canWrite:true,canPublish:true,suspended:false});
 firestore.seed(schema.generations,'current',{value:0});
 const repository=createIsolatedMarketplaceRepository({enabled:true,firestore:firestore.db,sdk:firestore.sdk,
  schema,authenticate:()=>({uid:'private-owner'}),allocateId:()=> 'example-store'});
 const published=await repository.save('store',{requestId:'publish-store',id:null,expectedRevision:0,publication:'publish',profile});
 assert.equal(published.ok,true);
 const http=createMarketplacePublicHttp({enabled:true,repository,consumeRateLimit:()=>({allowed:true})});
 const state={approved:true,reads:0,photoRevision:2,version:1};
 const publicManifest=async scope=>{
  const result=await repository.detail({kind:'store',id:scope.parentId});
  return state.approved&&result.ok&&result.profile.revision===scope.expectedParentRevision
   ?{ok:true,parentId:scope.parentId,parentRevision:published.revision,photoRevision:state.photoRevision,
     photos:[{imageId,derivativeId:'private-derivative-key',version:state.version}]}:{ok:false};
 };
 const photo=await sharp({create:{width:120,height:80,channels:3,background:'#2b7e44'}})
  .withExif({IFD0:{Artist:'private camera metadata'}}).jpeg().toBuffer();
 const publicBytes=createApprovedMediaByteDelivery({enabled:true,contract:{publicPhotos:async scope=>{
  const {expectedPhotoRevision,...parent}=scope;
  return expectedPhotoRevision===state.photoRevision?publicManifest(parent):{ok:false};
 }},consumeRateLimit:()=>({allowed:true}),readApprovedDerivative:async input=>{
  state.reads++;
  if(state.revokeOnRead)state.approved=false;
  return {derivativeId:input.derivativeId,version:input.version,contentType:'image/jpeg',bytes:photo};
 }});
 const handler=createStoreShareFetchHandler({enabled:true,marketingCardEnabled,canonicalOrigin:origin,media:{publicManifest,publicBytes},
  publicRuntime:{handle:(route,input,context)=>{
   assert.equal(route,'/api/staging/marketplace/detail');
   assert.deepEqual(input.headers,{'content-type':'application/json'});
   return http.handle('detail',input,context);
  }}});
 return {handler,state,imagePath:path+'/preview-'+published.revision+'-2.jpg',cardPath:path+'/card-'+published.revision+'.png',
  withdraw:()=>repository.save('store',{requestId:'withdraw-store',id:'example-store',expectedRevision:published.revision,
   publication:'withdraw',profile})};
}

test('crawlable Store HTML and social JPEG use only the current public projection and approved photo',async()=>{
 const {handler,imagePath,state}=await fixture();
 const page=await handler.fetch(request(path,{headers:{'user-agent':'Facebook crawler','cookie':'private=secret'}}));
 assert.equal(page.status,200);
 assert.match(page.headers.get('cache-control'),/no-store/);
 const body=await page.text();
 assert.ok(body.includes('બજાર &amp; दुकान Bikes | Bajuto'));
 assert.ok(body.includes('Bikes · અમદાવાદ · पुणे'));
 assert.ok(body.includes('og:image" content="'+origin+imagePath+'"'));
 assert.ok(body.includes('twitter:card" content="summary_large_image"'));
 assert.ok(body.includes('rel="canonical" href="'+origin+path+'"'));
 assert.ok(body.includes(origin+'/#store-example-store'));
 assert.doesNotMatch(body,/private-owner|private-derivative-key|data:image|<script|private=secret/);
 assert.equal(state.reads,0);
 assert.equal(await (await handler.fetch(request(path,{headers:{'user-agent':'regular browser'}}))).text(),body);
 assert.equal(await (await handler.fetch(request(path+'?fbclid=discarded'))).text(),body);
 const response=await handler.fetch(request(imagePath));
 assert.equal(response.status,200);
 assert.equal(response.headers.get('content-type'),'image/jpeg');
 assert.match(response.headers.get('cache-control'),/no-store/);
 const output=Buffer.from(await response.arrayBuffer());
 const metadata=await sharp(output).metadata();
 assert.deepEqual([metadata.width,metadata.height,metadata.format],[1200,630,'jpeg']);
 assert.equal(metadata.exif,undefined);
 const {data,info}=await sharp(output).raw().toBuffer({resolveWithObject:true});
 const pixel=(x,y)=>[...data.subarray((y*info.width+x)*info.channels,(y*info.width+x)*info.channels+3)];
 assert.ok(pixel(200,300)[1]>pixel(200,300)[0]+45,'approved green photo is visible');
 assert.ok(pixel(800,4)[0]>200&&pixel(800,4)[1]<180,'Bajuto orange accent is visible');
 assert.equal(state.reads,1);
 assert.equal((await handler.fetch(request(path,{method:'HEAD'}))).body,null);
 const logo=await readFile(new URL('../../features/stores/bajuto-logo.png',import.meta.url));
 assert.equal(createHash('sha256').update(logo).digest('hex'),'6469c8d882106c6a50b4053ecc6abf866ff8b125e3a0e5b2ddf3817e936ef6a1');
});

test('withdrawn Store and old share image expose no metadata or photo',async()=>{
 const {handler,imagePath,state,withdraw}=await fixture();
 assert.equal((await handler.fetch(request(path))).status,200);
 assert.equal((await withdraw()).ok,true);
 for(const route of [path,imagePath]){
  const response=await handler.fetch(request(route));
  assert.ok(response.status>=400);
  assert.equal(response.headers.get('x-robots-tag'),'noindex');
  assert.equal(await response.text(),'');
 }
 assert.equal(state.reads,0);
});

test('unapproved, replaced and revoked photos are denied without using owner/provider URLs',async()=>{
 const {handler,imagePath,state}=await fixture();
 state.approved=false;
 assert.doesNotMatch(await (await handler.fetch(request(path))).text(),/og:image/);
 assert.equal((await handler.fetch(request(imagePath))).status,404);
 assert.equal(state.reads,0);
 state.approved=true;
 state.photoRevision++;
 assert.equal((await handler.fetch(request(imagePath))).status,404);
 assert.equal(state.reads,0);
 state.photoRevision--;
 state.revokeOnRead=true;
 const revoked=await handler.fetch(request(imagePath));
 assert.equal(revoked.status,404);
 assert.equal(await revoked.text(),'');
 assert.equal(state.reads,1);
});

test('canonical sharing is opt-in, fragment-free and bound to the accepted Store and configured origin',async()=>{
 const input={origin,pageUrl:origin+'/index.html?private=discard#store-example-store',storeId:'example-store'};
 assert.deepEqual(buildPublicStoreLink({...input,canonical:true}),{ok:true,url:origin+path});
 assert.equal(buildPublicStoreLink(input).url,origin+'/index.html#store-example-store');
 assert.equal(buildPublicStoreLink({...input,canonical:true,storeId:'other'}).ok,false);
 assert.equal((await createStoreShareFetchHandler().fetch(request())).status,503);
 const {handler,imagePath}=await fixture();
 for(const url of ['https://wrong.example'+path,origin+'/stores/%2Fprivate',origin+imagePath+'?image=private']){
  assert.equal((await handler.fetch(new Request(url))).status,404);
 }
 assert.equal((await handler.fetch(request(path,{method:'POST'}))).status,405);
});

test('client cancellation stops preview work even if the public port has not returned',async()=>{
 const abort=new AbortController();
 let context;
 const handler=createStoreShareFetchHandler({enabled:true,canonicalOrigin:origin,
  publicRuntime:{handle:(_route,_input,options)=>{
   context=options;
   return new Promise(()=>{});
  }},
  media:{publicManifest:()=>assert.fail('Cancelled detail must not read media'),
   publicBytes:{read:()=>assert.fail('Cancelled detail must not read bytes')}}});
 const pending=handler.fetch(request(path,{signal:abort.signal}));
 abort.abort();
 const response=await pending;
 assert.equal(context.signal.aborted,true);
 assert.equal(response.status,503);
 assert.equal(await response.text(),'');
});


test('marketing PNG carries the approved photo, exact brand artwork and canonical QR',async()=>{
 const {handler,cardPath,state}=await fixture({marketingCardEnabled:true});
 const response=await handler.fetch(request(cardPath));
 assert.equal(response.status,200);
 assert.equal(response.headers.get('content-type'),'image/png');
 assert.equal(response.headers.get('content-disposition'),'attachment; filename="bajuto-store-example-store.png"');
 assert.match(response.headers.get('cache-control'),/no-store/);
 const png=Buffer.from(await response.arrayBuffer());
 const metadata=await sharp(png).metadata();
 assert.deepEqual([metadata.width,metadata.height,metadata.format],[1200,630,'png']);
 assert.equal(metadata.exif,undefined);
 assert.equal(state.reads,1);
 const raw=async pipeline=>pipeline.removeAlpha().raw().toBuffer();
 assert.deepEqual(await raw(sharp(png).extract({left:1028,top:478,width:152,height:152})),
  await raw(sharp(await QRCode.toBuffer(origin+path,{errorCorrectionLevel:'M',width:152,margin:4}))));
 const logo=await readFile(new URL('../../features/stores/bajuto-logo.png',import.meta.url));
 assert.deepEqual(await raw(sharp(png).extract({left:615,top:23,width:220,height:165})),
  await raw(sharp(logo).resize(220,165,{fit:'contain',background:'#ffffff'}).flatten({background:'#ffffff'})));
 const pixel=[...await raw(sharp(png).extract({left:200,top:300,width:1,height:1}))];
 assert.ok(pixel.every((channel,index)=>Math.abs(channel-[43,126,67][index])<=2));
});

test('marketing PNG fails closed on disabled, stale, unapproved, revoked and withdrawn Store states',async()=>{
 const disabled=await fixture();
 assert.equal((await disabled.handler.fetch(request(disabled.cardPath))).status,404);
 assert.equal(disabled.state.reads,0);
 const {handler,cardPath,state,withdraw}=await fixture({marketingCardEnabled:true});
 assert.equal((await handler.fetch(request(path+'/card-99.png'))).status,404);
 assert.equal((await handler.fetch(request(cardPath+'?photo=private'))).status,404);
 state.approved=false;
 assert.equal((await handler.fetch(request(cardPath))).status,404);
 assert.equal(state.reads,0);
 state.approved=true;
 state.revokeOnRead=true;
 assert.equal((await handler.fetch(request(cardPath))).status,404);
 assert.equal(state.reads,1);
 assert.equal((await withdraw()).ok,true);
 state.approved=true;
 const response=await handler.fetch(request(cardPath));
 assert.equal(response.status,503); // The public port intentionally unifies absent and unavailable records.
 assert.equal(response.headers.get('x-robots-tag'),'noindex');
 assert.equal(await response.text(),'');
 assert.equal(state.reads,1);
});
