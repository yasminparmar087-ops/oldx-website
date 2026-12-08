import test,{before,after} from 'node:test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';import {chromium} from 'playwright-core';import {startPreviewServer} from './preview-server.mjs';import {fakeFirestoreSdk} from '../integration/fake-firestore-sdk.mjs';import {createIsolatedMarketplaceRepository,MARKETPLACE_TEST_SCHEMA as m} from '../../scripts/firebase-marketplace-repository.mjs';
let server,browser,origin;const source=await readFile(new URL('../../index.html',import.meta.url),'utf8');before(async()=>{server=await startPreviewServer([]);origin='http://127.0.0.1:'+server.address().port;browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||'/usr/bin/chromium',headless:true,args:['--no-sandbox']});});after(async()=>{await browser?.close();await new Promise(r=>server.close(r));});
for(const locale of ['gu','hi','en'])test('existing Store form public catalogue share and withdrawal at '+(locale==='gu'?320:375)+'px '+locale,async()=>{const context=await browser.newContext({viewport:{width:locale==='gu'?320:375,height:850}});try{const remote=[];await context.route('**/*',route=>{if(new URL(route.request().url()).origin!==origin){remote.push(route.request().url());return route.abort();}if(route.request().url()===origin+'/fixture')return route.fulfill({contentType:'text/html',body:'<!doctype html><html><body></body></html>'});return route.continue();});const page=await context.newPage();await page.goto(origin+'/fixture');const f=fakeFirestoreSdk();let uid='seller',number=0,lost=false,catalogueReads=0;await page.exposeFunction('storeLoseAck',()=>lost=true);f.seed(m.actors,uid,{uid,canWrite:true,canPublish:true,suspended:false});f.seed(m.generations,'current',{value:0});const tokens=new Map();await page.exposeFunction('storePort',async(op,request)=>{const actor=uid,repo=createIsolatedMarketplaceRepository({enabled:true,firestore:f.db,sdk:f.sdk,schema:m,authenticate:()=>({uid:actor}),allocateId:()=> 'store-browser-'+(++number),readCursor:t=>tokens.get(t),issueCursor:v=>{const key='cursor-'+tokens.size;tokens.set(key,v);return key;}});if(op==='list'&&request.kind==='product')catalogueReads++;const result=await (op==='saveProduct'?repo.save('product',request):op==='save'?repo.save('store',request):repo[op](request));if(op==='save'&&lost&&result.ok){lost=false;return {ok:false,code:'OUTCOME_UNKNOWN'};}return result;});
 const start=source.indexOf('<section id="storePage"'),end=source.indexOf('</section>',start)+10;await page.setContent('<style>*{box-sizing:border-box}body{margin:8px}input,textarea,button{font:inherit;max-width:100%;min-height:44px}input,textarea{width:100%}p,button,h2{overflow-wrap:anywhere}[hidden]{display:none!important}</style>'+source.slice(start,end)+source.slice(source.indexOf('<section id="homeStoresSection"'),source.indexOf('</section>',source.indexOf('<section id="homeStoresSection"'))+10));
 const categories=source.slice(source.indexOf('function renderStoreCategoryChoices('),source.indexOf('async function openOwnStorePage('));
 await page.addScriptTag({content:"const olxCategories=[{id:'cars',name:'Cars'},{id:'electronics',name:'Electronics'}];"+categories});
 await page.addStyleTag({url:origin+'/features/marketplace/integration.css'});
 await page.evaluate(async locale=>{const {mountStoreIntegration}=await import('/features/marketplace/store-integration-dom.mjs'),{loadTranslator}=await import('/features/i18n/i18n.mjs'),{applyCatalog}=await import('/features/i18n/dom.mjs');const translator=await loadTranslator(locale);applyCatalog(document,translator);const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');let observer;const user={uid:'seller',getIdToken:async()=> 'fixture.token.only'};window.storeAuth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged:fn=>{observer=fn;return ()=>{};}};window.storeBridge=createFirebaseMarketplaceIntegration({enabled:true,auth:storeAuth,makeSessionId:()=>crypto.randomUUID(),onSession:s=>window.binding?.setSession(s),sendCommand:async(op,body,ctx)=>{if(ctx.credential!=='fixture.token.only')throw Error('Missing credential');const {kind,...input}=body;const r=await storePort(op,op==='owner'?body:input);return r.ok?{status:200,body:r}:r.code==='OUTCOME_UNKNOWN'?{status:202,body:{ok:false}}:{status:403,body:{ok:false,error:{code:r.code}}};}});window.storeSession=value=>{storeAuth.currentUser=value?user:null;observer(storeAuth.currentUser);};window.binding=mountStoreIntegration({root:document,enabled:true,canonicalStoreSharingEnabled:locale==='en',storeMarketingCardEnabled:locale==='en',ports:{...storeBridge.store,...Object.fromEntries(['list','detail'].map(k=>[k,r=>storePort(k,r)]))},getCategory:()=> 'cars',readPhotoReferences:async()=>['data:image/jpeg;base64,YQ=='],translate:key=>translator.t(key),share:locale==='gu'?undefined:value=>window.shared=value});storeSession(true);history.replaceState(null,'','#store');await binding.restoreRoute();},locale);
 await page.locator('input[name="storeCategory"][value="cars"]').check();await page.locator('input[name="storeCategory"][value="electronics"]').check();await page.locator('#storeShopName').fill('મૂળ Store Cafe\u0301');await page.locator('#trustedStoreDescription').fill('Seller original ગુજરાતી');await page.locator('#trustedStoreLocality').fill('Ahmedabad');await page.evaluate(()=>storeLoseAck());await page.locator('#saveStoreBtn').click();await page.waitForFunction(()=>binding.model.snapshot().canRetry);await page.locator('#trustedStoreRetry').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);await page.locator('#storeShopName').fill('Unsaved replacement');await page.locator('#trustedStoreLoad').click();await page.waitForFunction(()=>document.querySelector('#storeShopName').value==='મૂળ Store Cafe\u0301');assert.equal(await page.locator('input[name=storeCategory]:checked').count(),2);await page.locator('#trustedStoreDescription').fill('Edited authored text');await page.locator('#saveStoreBtn').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===2);await page.locator('#trustedStorePublish').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===3);const id=await page.evaluate(()=>binding.model.snapshot().owner.id);await page.evaluate(()=>binding.discover({category:'electronics'}));assert.equal(await page.locator('#homeStoresGrid button').textContent(),'મૂળ Store Cafe\u0301');await page.evaluate(async id=>binding.open(id),id);assert.equal(await page.locator('#storePublicWrap h2').textContent(),'મૂળ Store Cafe\u0301');
 if(locale==='gu'){
  await page.evaluate(async storeId=>{
   for(const [title,category,basePrice,isSold] of [
    ['Cafe\u0301 Reader','electronics',20,true],
    ['ગુજરાતી પુસ્તક','books',30,false],
    ['Café Camera','electronics',10,false]
   ]){
    const result=await storePort('saveProduct',{requestId:category+'-'+basePrice,id:null,expectedRevision:0,
     publication:'publish',profile:{title,category,basePrice,isSold,storeId,description:'Public item',locationLabel:'Ahmedabad',photos:[]}});
    if(!result.ok)throw new Error('Catalogue fixture publication failed');
   }
   await binding.open(storeId);
  },id);
  const reads=catalogueReads, cards=page.locator('#trustedCatalogueGrid button');
  await page.locator('#trustedCatalogueSort').selectOption('price-low');
  assert.match(await cards.first().textContent(),/Camera/);
  await page.locator('#trustedCatalogueCategory').selectOption('electronics');
  await page.locator('#trustedCatalogueSearch').fill('CAFÉ');
  assert.equal(await cards.count(),2);
  await page.locator('#trustedCatalogueAvailable').check();
  assert.equal(await cards.count(),1);
  assert.match(await cards.first().textContent(),/Camera/);
  await page.locator('#trustedCatalogueSearch').fill('no matching title');
  assert.equal(await cards.count(),0);
  assert.equal(await page.locator('#trustedCatalogueGrid [role=status]').isVisible(),true);
  assert.equal(catalogueReads,reads);
 }
 await page.evaluate(()=>{history.replaceState(null,'','?token=PRIVATE'+location.hash);});
 const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aezQAAAAASUVORK5CYII=','base64');
 let cardRequests=0;
 if(locale==='en')await context.route(origin+'/stores/'+id+'/card-3.png',route=>{
  cardRequests++;
  assert.equal(route.request().headers().referer,undefined);
  return route.fulfill({contentType:'image/png',body:png});
 });
 const downloadEvent=page.waitForEvent('download');
 await page.locator('#trustedStoreCardDownload').click();
 const card=await downloadEvent;
 if(locale==='en'){
  assert.equal(card.suggestedFilename(),'bajuto-store-'+id+'.png');
  assert.deepEqual(await readFile(await card.path()),png);
  assert.equal(cardRequests,1);
 }else{
  assert.equal(card.suggestedFilename(),'oldx-store-'+id+'.svg');
  const svg=await readFile(await card.path(),'utf8');
  assert.match(svg,/મૂળ Store/);assert.match(svg,new RegExp('#store-'+id));
  assert.doesNotMatch(svg,/PRIVATE|Ahmedabad|Edited authored text|<image/);
  const catalog=(await import('../../features/i18n/catalogs/'+locale+'.mjs')).default;
  assert.ok(svg.includes(catalog['market.store.cardCaption']));
 }
 if(locale==='gu'){
  const expected=origin+'/fixture#store-'+id;
  await page.evaluate(()=>{
   Object.defineProperty(navigator,'share',{configurable:true,value:undefined});
   Object.defineProperty(navigator,'clipboard',{configurable:true,value:{
    writeText:async url=>{window.sharedStoreUrl=url;}
   }});
  });
  await page.locator('#storeShareTopBtn').click();
  await page.waitForFunction(()=>Boolean(window.sharedStoreUrl));
  assert.equal(await page.evaluate(()=>sharedStoreUrl),expected);
  await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:undefined}));
  await page.locator('#storeShareTopBtn').click();
  assert.equal(await page.locator('#trustedStoreShareLink').inputValue(),expected);
  assert.equal(await page.locator('#trustedStoreShareLink').isVisible(),true);
 }else{
  await page.locator('#storeShareTopBtn').click();
  assert.equal(await page.evaluate(()=>shared.relativeUrl),(locale==='en'?'/stores/':'#store-')+id);
  assert.equal(await page.evaluate(()=>Object.hasOwn(shared,'ownerUid')),false);
 }
 await page.evaluate(()=>document.body.style.fontSize='200%');assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 await page.evaluate(async()=>{history.pushState(null,'','#store');await binding.restoreRoute();});await page.locator('#trustedStoreWithdraw').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===4);await page.evaluate(async id=>binding.open(id),id);assert.equal(await page.locator('#storePublicWrap').textContent(),'');assert.equal(await page.locator('#trustedStoreCardDownload').isVisible(),false);assert.equal(await page.locator('#trustedStoreShareLink').inputValue(),'');assert.equal(await page.locator('#trustedCatalogueFilters').isVisible(),false);assert.equal(await page.locator('#trustedCatalogueSearch').inputValue(),'');await page.evaluate(()=>storeSession(false));assert.equal(await page.locator('#storeShopName').inputValue(),'');assert.equal(await page.locator('#saveStoreBtn').isDisabled(),true);await page.evaluate(async()=>{history.pushState(null,'','#store');await binding.restoreRoute();});assert.equal(await page.locator('#storeFormWrap').isVisible(),false);assert.deepEqual(remote,[]);
 }finally{await context.close();}});

for(const locale of ['gu','hi','en'])test('Store replacement retains approved photo until publication and recovers one upload '+locale,async()=>{
 const context=await browser.newContext({viewport:{width:locale==='gu'?320:375,height:850}});
 try{
  await context.route('**/store-media-fixture',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><html><body></body></html>'}));
  const page=await context.newPage();page.setDefaultTimeout(7000);await page.goto(origin+'/store-media-fixture');
  const start=source.indexOf('<section id="storePage"'),end=source.indexOf('</section>',start)+10;
  await page.setContent('<style>*{box-sizing:border-box}body{margin:8px}input,button,img{max-width:100%}[hidden]{display:none!important}</style>'+source.slice(start,end));
  const png='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg==';
  await page.evaluate(async({locale,png})=>{
   const {mountStoreIntegration}=await import('/features/marketplace/store-integration-dom.mjs');
   const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');
   const t=await (await import('/features/i18n/i18n.mjs')).loadTranslator(locale);
   const oldId='old_store_123456789012',newId='new_store_123456789012',id='store-photos';
   const bytes=Uint8Array.from(atob(png),x=>x.charCodeAt(0));
   const ref=imageId=>({kind:'managed',imageId}),fields={name:'મૂળ Store',description:'मूल दुकान',category:'cars',locationLabel:'Ahmedabad'};
   let notify,revision=3,publicRevision=3,ownerPhoto=oldId,publicPhoto=oldId,approved=false;
   window.uploads=[];window.savedPhotos=[];
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:null,onIdTokenChanged(fn){notify=fn;return ()=>{};}};
   window.storeBridge=createFirebaseMarketplaceIntegration({enabled:true,auth,onSession:value=>window.sessionChange=binding.setSession(value),
    sendCommand:async(op,body,{credential})=>{
     if(credential!=='owner.fixture.token')return {status:403,body:{error:{code:'DENIED'}}};
     if(op==='owner')return {status:200,body:{ok:true,id,revision,profile:{...fields,photos:[ref(ownerPhoto)]},published:true,publicationRevision:publicRevision,receipt:null}};
     if(body.publication==='publish'&&!approved)return {status:409,body:{error:{code:'PHOTOS_REQUIRED'}}};
     ownerPhoto=body.profile.photos[0].imageId;savedPhotos.push(ownerPhoto);revision++;
     if(body.publication==='publish'){publicRevision=revision;publicPhoto=ownerPhoto;}
     return {status:200,body:{ok:true,status:'saved',id,revision,generation:1}};
    },
    sendRead:async op=>({status:200,body:op==='detail'?{ok:true,profile:{id,kind:'store',revision:publicRevision,...fields}}:{ok:true,items:[],nextCursor:null}}),
    storeMedia:{
     sendUpload:async(intent,data,{credential})=>{
      if(credential!=='owner.fixture.token'||intent.kind!=='store'||intent.parentId!==id||intent.expectedParentRevision!==3||data.length!==bytes.length)throw Error('Wrong scope');
      uploads.push(intent.requestId);return {status:202};
     },
     sendCommand:async(op,body,{credential})=>{
      if(credential!=='owner.fixture.token')return {status:403};
      if(op==='ownerPhotos')return {status:200,body:{ok:true,parentId:id,parentRevision:revision,photoRevision:1,photos:[ref(ownerPhoto)]}};
      if(body.requestId!==uploads[0])throw Error('Retry changed receipt');
      return {status:200,body:{ok:true,state:'quarantined',parentRevision:3,imageId:newId}};
     },
     readManifest:async({expectedParentRevision})=>expectedParentRevision===publicRevision?{ok:true,parentId:id,parentRevision:publicRevision,photoRevision:publicRevision,photos:[{imageId:publicPhoto,derivativeId:'approved',version:publicRevision}]}:{ok:false},
     readBytes:async request=>request.imageId===publicPhoto&&request.expectedParentRevision===publicRevision?{ok:true,bytes,headers:{'Content-Type':'image/png'}}:{ok:false}
    }});
   window.binding=mountStoreIntegration({enabled:true,ports:storeBridge.store,media:storeBridge.storeMedia,translate:t.t,getCategory:()=> 'cars'});
   window.switchStoreAccount=async uid=>{auth.currentUser=uid?{uid,getIdToken:async()=>uid+'.fixture.token'}:null;notify(auth.currentUser);await sessionChange;};
   window.editStore=async()=>{history.replaceState(null,'','#store');await binding.restoreRoute();};
   window.openStore=()=>binding.open(id);window.approveStore=()=>{approved=true;};
   await switchStoreAccount('owner');await openStore();
  },{locale,png});
  const publicImage=page.locator('#storePublicWrap img[src^="blob:"]');
  await publicImage.waitFor();const oldUrl=await publicImage.getAttribute('src');
  await page.evaluate(()=>editStore());
  const workflow=page.locator('.oldx-photo-workflow');
  await workflow.locator('[data-photo-action=remove]').click();
  await page.locator('#storePhotoFile').setInputFiles({name:'replacement.png',mimeType:'image/png',buffer:Buffer.from(png,'base64')});
  const upload=workflow.locator('[data-photo-action=upload]');
  await upload.click();await page.waitForFunction(()=>uploads.length===1);await upload.click();
  await page.waitForFunction(()=>document.querySelector('.oldx-photo-workflow [data-photo-action=upload]')?.disabled);
  await page.locator('#saveStoreBtn').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===4);
  await page.evaluate(()=>openStore());await publicImage.waitFor();
  assert.equal(await page.evaluate(()=>binding.model.snapshot().store.revision),3);
  assert.equal(await page.evaluate(async url=>{try{await fetch(url);return false;}catch{return true;}},oldUrl),true);
  await page.evaluate(async()=>{await editStore();approveStore();});
  await page.locator('#trustedStorePublish').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===5);
  await page.evaluate(()=>openStore());await publicImage.waitFor();
  assert.equal(await page.evaluate(()=>binding.model.snapshot().store.revision),5);
  assert.deepEqual(await page.evaluate(()=>savedPhotos),['new_store_123456789012','new_store_123456789012']);
  assert.equal(await page.evaluate(()=>uploads.length),1);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  await page.evaluate(async()=>{await editStore();await switchStoreAccount('foreign');});
  assert.equal(await page.locator('#storeShopName').inputValue(),'');
  assert.equal(await workflow.locator('[data-photo-action=remove]').count(),0);
  await page.evaluate(()=>switchStoreAccount(null));
  assert.equal(await page.locator('#saveStoreBtn').isDisabled(),true);
 }finally{await context.close();}
});

test('Store photo-read single-flight blocks duplicate Submit and stale account-switch completion at 375px',async()=>{
 const context=await browser.newContext({viewport:{width:375,height:780}});
 try{
  await context.route('**/store-save-fixture',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><html><body></body></html>'}));
  const page=await context.newPage();
  await page.goto(origin+'/store-save-fixture');
  const start=source.indexOf('<section id="storePage"'),end=source.indexOf('</section>',start)+10;
  await page.setContent('<style>[hidden]{display:none!important}</style>'+source.slice(start,end));
  await page.evaluate(async()=>{
   const {mountStoreIntegration}=await import('/features/marketplace/store-integration-dom.mjs');
   window.saveCount=0;window.photoReadCount=0;window.finishPhotoRead=null;
   window.binding=mountStoreIntegration({root:document,enabled:true,
    ports:{
     save:async body=>{saveCount++;return {ok:true,id:'store-single-flight',revision:body.expectedRevision+1};},
     owner:async()=>({ok:false,code:'UNAVAILABLE'})
    },getCategory:()=> 'cars',
    readPhotoReferences:()=>{photoReadCount++;return new Promise(resolve=>{finishPhotoRead=resolve;});}});
   await binding.setSession({uid:'seller',sessionId:'seller-scope'});
   history.replaceState(null,'','#store');
   await binding.restoreRoute();
   document.getElementById('storeShopName').value='Seller Store';
   document.getElementById('trustedStoreDescription').value='Seller description';
   document.getElementById('trustedStoreLocality').value='Ahmedabad';
  });
  const twice=await page.evaluate(()=>{
   const form=document.getElementById('createStoreForm');
   for(let i=0;i<2;i++)form.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));
   return {photoReads:photoReadCount,disabled:document.getElementById('saveStoreBtn').disabled};
  });
  assert.deepEqual(twice,{photoReads:1,disabled:true});
  await page.evaluate(()=>finishPhotoRead(['data:image/jpeg;base64,YQ==']));
  await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);
  assert.equal(await page.evaluate(()=>saveCount),1);
  await page.evaluate(()=>{
   document.getElementById('createStoreForm').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));
  });
  assert.equal(await page.evaluate(()=>photoReadCount),2);
  await page.evaluate(()=>binding.setSession(null));
  await page.evaluate(()=>finishPhotoRead(['data:image/jpeg;base64,YQ==']));
  await page.waitForTimeout(20);
  assert.equal(await page.evaluate(()=>saveCount),1,'stale photo result must not submit after logout');
  assert.equal(await page.locator('#storeShopName').inputValue(),'');
  assert.equal(await page.locator('#saveStoreBtn').isDisabled(),true);
 }finally{await context.close();}
});

test('Store sharing opts into canonical social links without changing the storefront route',async()=>{
 const context=await browser.newContext({viewport:{width:375,height:820}});
 try{
  const start=source.indexOf('<section id="storePage"'),end=source.indexOf('</section>',start)+10;
  await context.route('**/*',route=>{
   const url=new URL(route.request().url());
   if(url.origin!==origin)return route.abort();
   if(url.pathname==='/canonical-share-fixture')return route.fulfill({contentType:'text/html',
    body:'<!doctype html><style>[hidden]{display:none!important}</style>'+source.slice(start,end)});
   return route.continue();
  });
  const page=await context.newPage();
  await page.goto(origin+'/canonical-share-fixture');
  await page.evaluate(async()=>{
   const {mountStoreIntegration}=await import('/features/marketplace/store-integration-dom.mjs');
   window.sharedLinks=[];
   const store={id:'public-store',kind:'store',name:'Bajuto Store',revision:1,description:'Public',
    category:'bikes',locationLabel:'Ahmedabad'};
   const binding=mountStoreIntegration({enabled:true,canonicalStoreSharingEnabled:true,
    ports:{detail:async()=>({ok:true,profile:store}),list:async()=>({ok:true,items:[],nextCursor:null})},
    share:input=>sharedLinks.push(input)});
   await binding.open(store.id);
   history.replaceState(null,'','?private=discard'+location.hash);
  });
  await page.locator('#storeShareTopBtn').click();
  assert.deepEqual(await page.evaluate(()=>sharedLinks),[
   {storeId:'public-store',title:'Bajuto Store',relativeUrl:'/stores/public-store'}
  ]);
  assert.equal(await page.evaluate(()=>location.hash),'#store-public-store');
 }finally{await context.close();}
});

test('marketing editor defaults off, bounds photo choices, and clears private state',async()=>{
 const context=await browser.newContext({viewport:{width:375,height:850}});
 try{
  await context.route(origin+'/marketing-fixture',route=>route.fulfill({contentType:'text/html',
   body:'<!doctype html><html><body>'+source.match(/<fieldset id="storeMarketingEditor"[\s\S]*?<\/fieldset>/)[0]+'</body></html>'}));
  const page=await context.newPage();
  await page.goto(origin+'/marketing-fixture');
  await page.evaluate(async()=>{
   const {mountStoreMarketingEditor}=await import('/features/marketplace/store-marketing-editor.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const {applyCatalog}=await import('/features/i18n/dom.mjs');
   let translator=await loadTranslator('gu');
   applyCatalog(document,translator);
   window.marketingEditor=mountStoreMarketingEditor({root:document,translate:key=>translator.t(key),getOwner:()=>({id:'sample-store'}),
    ports:{list:async input=>input.storeId==='sample-store'
     ?{ok:true,items:[{id:'published-product',revision:2,title:'પ્રકાશિત Product',storeId:'sample-store'}],nextCursor:null}
     :{ok:false}},
    media:{readManifest:async()=>({ok:true,parentId:'published-product',parentRevision:2,photoRevision:3,
     photos:[0,1,2,3].map(index=>({imageId:'fixture_photo_id_000'+index,version:1}))})}});
   window.changeMarketingLocale=async locale=>{translator=await loadTranslator(locale);applyCatalog(document,translator);marketingEditor.render();};
  });
  assert.equal(await page.locator('#storeMarketingName').isDisabled(),true);
  assert.equal(await page.locator('#storeMarketingNumber').isDisabled(),true);
  assert.deepEqual(await page.evaluate(()=>marketingEditor.read()),{ownerName:null,contact:null,photos:[]});
  await page.locator('#storeMarketingNameOn').check();
  await page.locator('#storeMarketingName').fill('મીરા પટેલ');
  await page.locator('#storeMarketingContactOn').check();
  await page.locator('#storeMarketingType').selectOption('whatsapp');
  await page.locator('#storeMarketingNumber').fill('+12025550142');
  await page.locator('#storeMarketingBrowse').click();
  const choices=page.locator('#storeMarketingChoices button');
  await choices.nth(0).click();
  await choices.nth(1).click();
  await choices.nth(2).click();
  assert.equal(await choices.nth(3).isDisabled(),true);
  const saved=await page.evaluate(()=>marketingEditor.read());
  assert.equal(saved.ownerName,'મીરા પટેલ');
  assert.deepEqual(saved.contact,{type:'whatsapp',number:'+12025550142'});
  assert.equal(saved.photos.length,3);
  await page.evaluate(value=>marketingEditor.restore(value),saved);
  await page.evaluate(()=>changeMarketingLocale('hi'));
  assert.match(await page.locator('#storeMarketingSelected button').first().textContent(),/फ़ोटो हटाएँ/);
  await page.locator('#storeMarketingSelected button').first().click();
  await page.locator('#storeMarketingContactOn').uncheck();
  assert.equal(await page.evaluate(()=>marketingEditor.read().contact),null);
  assert.equal(await page.evaluate(()=>marketingEditor.read().photos.length),2);
  await page.evaluate(()=>marketingEditor.restore(null));
  assert.equal(await page.locator('#storeMarketingName').inputValue(),'');
  assert.equal(await page.locator('#storeMarketingNumber').inputValue(),'');
  assert.equal(await choices.count(),0);
  assert.equal(await page.locator('#storeMarketingSelected button').count(),0);
 }finally{await context.close();}
});
