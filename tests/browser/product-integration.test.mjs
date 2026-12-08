import test,{before,after} from 'node:test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';import {chromium} from 'playwright-core';import {startPreviewServer} from './preview-server.mjs';
import {createMarketplacePublicHttp} from '../../scripts/marketplace-public-http.mjs';
import {createProductConversationHttp} from '../../scripts/product-conversation-http.mjs';
import {fakeFirestoreSdk} from '../integration/fake-firestore-sdk.mjs';
import {createIsolatedMarketplaceRepository,MARKETPLACE_TEST_SCHEMA as m} from '../../scripts/firebase-marketplace-repository.mjs';
import {createIsolatedProductConversationRepository,PRODUCT_CONVERSATION_TEST_SCHEMA as c,productConversationBlockKey} from '../../scripts/firebase-product-conversation-repository.mjs';
const source=await readFile(new URL('../../index.html',import.meta.url),'utf8');let browser,server,origin;
before(async()=>{server=await startPreviewServer([]);origin='http://127.0.0.1:'+server.address().port;browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||'/usr/bin/chromium',headless:true,args:['--no-sandbox']});});after(async()=>{await browser?.close();await new Promise(r=>server.close(r));});
const slice=(start,end)=>source.slice(source.indexOf(start),source.indexOf(end,source.indexOf(start)));
async function fixture(width,locale){
 const context=await browser.newContext({viewport:{width,height:850}}),remote=[];await context.route('**/*',route=>{if(new URL(route.request().url()).origin!==origin){remote.push(route.request().url());return route.abort();}if(route.request().url()===origin+'/fixture')return route.fulfill({contentType:'text/html',body:'<!doctype html><html><body></body></html>'});return route.continue();});const page=await context.newPage();await page.goto(origin+'/fixture');
 const tokens=new Map(),readCursor=key=>tokens.get(key),issueCursor=value=>{const key='cursor-'+tokens.size;tokens.set(key,value);return key;};const f=fakeFirestoreSdk();let uid='seller',sequence=0,lost=false;f.seed(m.actors,uid,{uid,canWrite:true,canPublish:true,suspended:false});f.seed(m.generations,'current',{value:0});for(const actor of ['buyer','seller'])f.seed(c.actors,actor,{uid:actor,canInteract:true,suspended:false});for(const[a,b]of[['seller','buyer'],['buyer','seller']])f.seed(c.blocks,productConversationBlockKey(a,b),{blockerUid:a,blockedUid:b,blocked:false});
 await page.exposeFunction('fixtureSession',value=>uid=value);await page.exposeFunction('fixtureLoseAck',()=>lost=true);
 await page.exposeFunction('fixturePort',async(operation,request,credential)=>{const actor=uid,auth=()=>actor?{uid:actor}:null,market=createIsolatedMarketplaceRepository({enabled:true,firestore:f.db,sdk:f.sdk,schema:m,authenticate:auth,allocateId:()=> 'browser-product',issueCursor,readCursor}),chat=createIsolatedProductConversationRepository({enabled:true,firestore:f.db,sdk:f.sdk,schema:c,marketplaceSchema:m,authenticate:auth,readCursor,issueCursor});const result=operation.startsWith('public.')?await createMarketplacePublicHttp({enabled:true,repository:market,consumeRateLimit:()=>({allowed:true})}).handle(operation.slice(7),{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(request)}):operation==='store.save'?await market.save('store',request):operation==='save'?await market.save('product',request):operation==='archive'?await market.archive('product',request):['list','detail','owner'].includes(operation)?await market[operation](request):await createProductConversationHttp({enabled:true,verifyFirebaseToken:token=>credential===undefined?auth():token===actor+'.fixture.token'?auth():null,consumeRateLimit:()=>({allowed:true}),createRepository:()=>chat}).handle(operation,{method:'POST',headers:{authorization:'Bearer '+(credential??'isolated.test.token'),'content-type':'application/json'},body:JSON.stringify(request)}).then(r=>credential!==undefined?r:r.body.ok?r.body:{ok:false,code:r.body.error.code});if(lost&&(result.ok||result.body?.ok)){lost=false;return credential===undefined?{ok:false,code:'OUTCOME_UNKNOWN'}:{status:202};}return result;});
 async function boot(locale){let markup=slice('<div id="sellWizardPage"','    <!-- SKELETON LOADING SLIDE VIEW -->')+slice('<div id="productDetailView"','    <!-- IMAGE LIGHTBOX')+slice('<div id="fullChatPage"','    <!-- SELL FLOW PAGE -->')+source.slice(source.indexOf('<section id="storePage"'),source.indexOf('</section>',source.indexOf('<section id="storePage"'))+10)+source.slice(source.indexOf('<section id="homeStoresSection"'),source.indexOf('</section>',source.indexOf('<section id="homeStoresSection"'))+10)+source.slice(source.indexOf('<section id="homeServicesPreviewSection"'),source.indexOf('</section>',source.indexOf('<section id="homeServicesPreviewSection"'))+10);markup=markup.replace(/\ssrc="[^"]*"/g,'');
 const search=source.match(/<input[^>]*id="searchInput"[^>]*>/)[0],grid=source.match(/<div id="productGrid"[^>]*><\/div>/)[0],status=source.match(/<p id="productPortStatus"[^>]*><\/p>/)[0];
 await page.setContent('<style>*{box-sizing:border-box}body{margin:8px}input,textarea,select,button{max-width:100%;min-height:44px;font:inherit}input,textarea,select{width:100%}button,p,span,h2,legend{overflow-wrap:anywhere}#wizardStage3,#wizardStage4{display:block!important}#fullChatPage{position:static!important}#fullChatMessages{max-height:300px;overflow:auto}#productGrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}#productIntegrationPanel div{display:flex;flex-wrap:wrap;gap:4px}[hidden]{display:none!important}</style>'+status+'<div id="homeView">'+search+grid+source.match(/<button type="button" id="productNext"[^>]*>[^<]*<\/button>/)[0]+'</div>'+markup+'<div id="inboxModal" style="display:none"><div id="inboxConversationsList"></div></div>');
 await page.addScriptTag({content:slice('function calculatePrices(source)', 'function openInboxModal()')+slice('function handleAiImagePreview(event)', 'const olxCategories =')});
 await page.addStyleTag({url:origin+'/features/marketplace/integration.css'});
 await page.evaluate(async locale=>{const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs'),{loadTranslator}=await import('/features/i18n/i18n.mjs'),{applyCatalog}=await import('/features/i18n/dom.mjs');const {createMarketplacePublicClient}=await import('/features/marketplace/public-read-client.mjs');window.publicPorts=createMarketplacePublicClient({enabled:true,sendRead:(op,body)=>fixturePort('public.'+op,body)});const t=await loadTranslator(locale);applyCatalog(document,t);let key=0;const instance=crypto.randomUUID();const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');let notify,session;const auth={app:{options:{projectId:'oldx-staging'}},currentUser:null,onIdTokenChanged:fn=>{notify=fn;return ()=>{};}};const bridge=createFirebaseMarketplaceIntegration({enabled:true,auth,makeSessionId:()=>auth.currentUser.uid+"-session",onSession:value=>session=value,sendProductConversation:(op,body,{credential})=>fixturePort(op,body,credential)});window.useChatSession=async uid=>{auth.currentUser=uid?{uid,getIdToken:async()=>uid+'.fixture.token'}:null;notify(auth.currentUser);return binding.setSession(session);};window.binding=mountProductIntegration({root:document,enabled:true,ports:Object.fromEntries(['save','archive','list','detail','owner','open','send','read','inbox','inboxPage','thread'].map(op=>[op,(body,ctx)=>window.publicPorts[op]?window.publicPorts[op](body,ctx):bridge.product[op]&&['open','send','thread','read','inboxPage'].includes(op)?bridge.product[op](body,ctx):window.fixturePort(op,body)])),getCategory:()=> 'cars',readPhotoReferences:async()=>Array.from(document.querySelectorAll('#aiImagePreviewContainer img'),n=>n.src),makeRequestId:()=> 'browser-'+instance+'-'+(++key),translate:key=>t.t(key)});await useChatSession('seller');if(!location.hash)binding.show('sellWizardPage');document.getElementById('adDistrict').add(new Option('Ahmedabad','Ahmedabad'));},locale);}
 await boot(locale);return {context,page,remote,boot};
}
for(const width of [320,375,768,1280])test('actual Product form/discovery/detail/Chat SDK journey at '+width+'px',async()=>{const locale=width===320?'gu':width===375?'hi':'en',{context,page,remote}=await fixture(width,locale);try{
 await page.locator('#adTitle').fill('વેચનાર नमूना '+ 'Long name '.repeat(4));await page.locator('#adDesc').fill('Seller-authored ગુજરાતી हिन्दी text');await page.locator('#adPrice').fill('123456.75');await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);await page.locator('#adTitle').fill('Edited ગુજરાતી नमूना Product');await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===2);
 // Real file input and existing preview container, no external upload.
 await page.locator('#adImages').setInputFiles({name:'sample.png',mimeType:'image/png',buffer:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg==','base64')});assert.equal(await page.locator('#adImages').evaluate(n=>n.files.length),1);await page.waitForFunction(()=>document.querySelector('#aiImagePreviewContainer img')?.complete);
 await page.locator('#adMrpPrice').fill('123456.75');await page.locator('#adVillage').fill('Sample area');await page.locator('#adSubmitBtn').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===3);
 await page.evaluate(async()=>{await fixtureSession('buyer');await useChatSession('buyer');binding.show('homeView');await binding.model.discover();});await page.locator('#productGrid button').click();await page.waitForFunction(()=>binding.model.snapshot().detail?.id==='browser-product');assert.equal(await page.locator('#detailDescription').textContent(),'Seller-authored ગુજરાતી हिन्दी text');await page.locator('#productEnquire').click();await page.locator('#fullChatInput').fill('Private ગુજરાતી enquiry');await page.locator('#chatSendButton').click();await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('Private ગુજરાતી enquiry'));
 await page.evaluate(async()=>{await fixtureSession('seller');const changing=useChatSession('seller');window.clearedAtSwitch=document.getElementById('fullChatMessages').textContent==='';await changing;binding.show('sellWizardPage');});assert.equal(await page.locator('#adTitle').inputValue(),'');assert.equal(await page.evaluate(()=>clearedAtSwitch),true);await page.locator('#productOwnerInbox').click();await page.waitForFunction(()=>document.querySelector('#inboxConversationsList button'));await page.locator('#inboxConversationsList button').click();assert.equal(await page.locator('#inboxModal').isVisible(),false);await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('Private ગુજરાતી enquiry'));await page.locator('#fullChatInput').fill('Reply हिन्दी હા');if(width===320)await page.evaluate(()=>fixtureLoseAck());await page.locator('#fullChatInput').press('Enter');if(width===320){await page.locator('#productChatRetry').click();await page.waitForFunction(()=>document.getElementById('productChatRetry').hidden);}await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('Reply हिन्दी હા'));
 await page.evaluate(()=>{document.body.style.fontSize='200%';});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);await page.goBack();assert.equal(await page.locator('#fullChatMessages').textContent(),'');await page.goForward();await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('Reply हिन्दी હા'));assert.deepEqual(remote,[]);
 }finally{await context.close();}});
test('trusted Product search filters the loaded page without keystroke re-reads or legacy rendering',async()=>{
 const {context,page,remote}=await fixture(375,'gu');
 try{
  await page.evaluate(async()=>{
   window.trustedSearchReads=0;
   window.legacySearchRuns=0;
   window.handleSearchInput=()=>{legacySearchRuns++;document.getElementById('productGrid').textContent='LEGACY CONTENT';};
   window.publicPorts={...window.publicPorts,list:async()=>{
    trustedSearchReads++;
    return {ok:true,items:[
     {id:'p-gu',kind:'product',revision:1,title:'ગુજરાતી ફોન',description:'સારો ફોન',category:'cars',locationLabel:'Ahmedabad',basePrice:100,isSold:false,storeId:null},
     {id:'p-en',kind:'product',revision:1,title:'Car listing',description:'Road car',category:'cars',locationLabel:'Rajkot',basePrice:200,isSold:false,storeId:null}
    ],nextCursor:null};
   }};
   await binding.navigate('home');
  });
  assert.equal(await page.locator('#productGrid button').count(),2);
  const reads=await page.evaluate(()=>trustedSearchReads);
  assert.equal(reads,1);
  await page.locator('#searchInput').fill('ફોન');
  assert.equal(await page.locator('#productGrid button').count(),1);
  assert.match(await page.locator('#productGrid button').first().textContent(),/ગુજરાતી ફોન/);
  await page.locator('#searchInput').fill('car');
  assert.equal(await page.locator('#productGrid button').count(),1);
  assert.match(await page.locator('#productGrid button').first().textContent(),/Car listing/);
  await page.locator('#searchInput').fill('no-match');
  assert.equal(await page.locator('#productGrid button').count(),0);
  await page.locator('#searchInput').fill('');
  assert.equal(await page.locator('#productGrid button').count(),2);
  assert.deepEqual(await page.evaluate(()=>[trustedSearchReads,legacySearchRuns]),[reads,0]);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('trusted Product draft prevents duplicate writes during asynchronous form preparation',async()=>{
 const {context,page}=await fixture(375,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   window.draftPreparations=[];
   window.draftWrites=[];
   window.binding=mountProductIntegration({enabled:true,root:document,
    readProfile:()=>new Promise(resolve=>draftPreparations.push(resolve)),
    ports:{save:body=>{draftWrites.push(body);return {ok:true,id:'draft-product',revision:body.expectedRevision+1};}}
   });
   await binding.setSession({uid:'seller',sessionId:'seller-session'});
   binding.show('sellWizardPage');
  });
  const save=page.locator('#productSaveDraft');
  await save.click();
  assert.equal(await save.isDisabled(),true);
  await save.dispatchEvent('click');
  assert.equal(await page.evaluate(()=>draftPreparations.length),1);
  await page.evaluate(()=>draftPreparations[0]({title:'ગુજરાતી draft',photos:[]}));
  await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);
  assert.equal(await save.isDisabled(),false);
  await save.click();
  await page.evaluate(()=>draftPreparations[1]({title:'Edited draft',photos:[]}));
  await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===2);
  assert.deepEqual(await page.evaluate(()=>draftWrites.map(item=>item.expectedRevision)),[0,1]);
 }finally{await context.close();}
});
test('Product Chat route keeps the composer hidden for guest or unverified threads',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   window.threadLookups=[];
   window.chatReads=0;
   window.binding=mountProductIntegration({enabled:true,root:document,
    ports:{thread:body=>new Promise(resolve=>threadLookups.push({id:body.threadId,resolve})),
     read:()=>{chatReads++;return {ok:false,code:'DENIED'};}}
   });
   await binding.navigate('thread','private-thread');
  });
  const chat=page.locator('#fullChatPage');
  await chat.waitFor({state:'hidden',timeout:1000});
  assert.equal(await page.evaluate(()=>threadLookups.length),0);

  await page.evaluate(()=>{void binding.setSession({uid:'buyer',sessionId:'buyer-session'});});
  await page.waitForFunction(()=>threadLookups.length===1);
  assert.equal(await chat.isVisible(),false);
  await page.evaluate(()=>threadLookups[0].resolve({ok:false,code:'DENIED'}));
  await page.waitForFunction(()=>binding.model.snapshot().statuses.thread==='unavailable');
  assert.equal(await chat.isVisible(),false);

  await page.evaluate(()=>{void binding.navigate('thread','another-thread');});
  await page.waitForFunction(()=>threadLookups.length===2);
  await page.evaluate(async()=>{
   await binding.setSession(null);
   threadLookups[1].resolve({ok:true,thread:{id:'another-thread',productId:'listing',productRevision:1,revision:1,role:'buyer'}});
  });
  await chat.waitFor({state:'hidden',timeout:1000});
  assert.equal(await page.locator('#fullChatMessages').textContent(),'');
  assert.equal(await page.evaluate(()=>chatReads),0);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});
test('shared host immediately hides a verified Product Chat on logout and account switch',async()=>{
 const {context,page,remote}=await fixture(375,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   history.replaceState(null,'','#chat-private-thread');
   const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');
   const thread={id:'private-thread',productId:'product-one',productRevision:1,revision:1,role:'buyer'};
   window.host=mountMarketplaceHost({enabled:true,root:document,
    product:{ports:{
     thread:async(_,{session})=>session?.uid==='buyer'?{ok:true,thread}:{ok:false,code:'DENIED'},
     read:async(_,{session})=>session?.uid==='buyer'?{ok:true,thread,messages:[{sequence:1,senderRole:'buyer',text:'private message'}],hasMore:false}:{ok:false,code:'DENIED'}
    }},
    store:{ports:{}}
   });
   await host.setSession({uid:'buyer',sessionId:'buyer-session'});
  });
  assert.equal(await page.locator('#fullChatPage').isVisible(),true);
  assert.match(await page.locator('#fullChatMessages').textContent(),/private message/);
  const observed=await page.evaluate(async()=>{
   const logout=host.setSession(null);
   const hiddenImmediatelyOnLogout=document.getElementById('fullChatPage').style.display==='none';
   await logout;
   const hiddenAfterLogout=document.getElementById('fullChatPage').style.display==='none';
   const clearedOnLogout=document.getElementById('fullChatMessages').textContent==='';
   await host.setSession({uid:'buyer',sessionId:'buyer-new'});
   const restoredForBuyer=document.getElementById('fullChatPage').style.display==='flex';
   const switchAccount=host.setSession({uid:'foreign',sessionId:'foreign-session'});
   const hiddenImmediatelyOnSwitch=document.getElementById('fullChatPage').style.display==='none';
   await switchAccount;
   const deniedAccountStillHidden=document.getElementById('fullChatPage').style.display==='none';
   const noForeignPrivateText=document.getElementById('fullChatMessages').textContent==='';
   await host.destroy();
   return {hiddenImmediatelyOnLogout,hiddenAfterLogout,clearedOnLogout,restoredForBuyer,hiddenImmediatelyOnSwitch,deniedAccountStillHidden,noForeignPrivateText,hash:location.hash};
  });
  assert.deepEqual(observed,{
   hiddenImmediatelyOnLogout:true,hiddenAfterLogout:true,clearedOnLogout:true,
   restoredForBuyer:true,hiddenImmediatelyOnSwitch:true,deniedAccountStillHidden:true,noForeignPrivateText:true,
   hash:'#chat-private-thread'
  });
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('actual controls preserve unknown-outcome retry key and clear private content offline',async()=>{const {context,page}=await fixture(320,'gu');try{await page.locator('#adTitle').fill('Sample product');await page.locator('#adDesc').fill('Private draft');await page.locator('#adPrice').fill('10');await page.evaluate(()=>fixtureLoseAck());await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().command.canRetry);assert.equal(await page.locator('#productSaveDraft').isDisabled(),true);await page.locator('#productRetry').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);await page.evaluate(()=>window.dispatchEvent(new Event('offline')));assert.equal(await page.locator('#fullChatMessages').textContent(),'');assert.equal(await page.locator('#productPortStatus').getAttribute('role'),'status');}finally{await context.close();}});
test('language switching, narrow keyboard viewport, and delayed private-form preparation cannot cross sessions',async()=>{const {context,page}=await fixture(320,'en');try{
 await page.evaluate(async()=>{const {loadTranslator}=await import('/features/i18n/i18n.mjs'),{applyCatalog}=await import('/features/i18n/dom.mjs');for(const locale of ['gu','hi','en']){const catalog=await loadTranslator(locale);applyCatalog(document,catalog);document.dispatchEvent(new CustomEvent('oldx:locale-changed',{detail:{locale}}));} });await page.waitForFunction(()=>document.getElementById('productSaveDraft').textContent==='Save private draft');await page.locator('#adTitle').fill('Private previous seller');
 await page.evaluate(async()=>{binding.destroy();const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');window.calls=0;window.binding=mountProductIntegration({enabled:true,root:document,ports:{save:()=>{calls++;return {ok:true,id:'p',revision:1};}},readProfile:()=>new Promise(resolve=>window.finishDraft=resolve)});binding.setSession({uid:'seller',sessionId:'one'});binding.show('sellWizardPage');});await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>typeof finishDraft==='function');await page.evaluate(()=>{binding.setSession({uid:'buyer',sessionId:'two'});finishDraft({title:'Private previous seller',photos:[]});});await page.waitForTimeout(20);assert.equal(await page.evaluate(()=>calls),0);assert.equal(await page.locator('#adTitle').inputValue(),'');
 await page.evaluate(()=>binding.show('fullChatPage'));await page.setViewportSize({width:320,height:480});await page.locator('#fullChatInput').focus();await page.locator('#fullChatInput').scrollIntoViewIfNeeded();assert.equal(await page.locator('#fullChatInput').evaluate(n=>document.activeElement===n),true);assert.equal(await page.locator('#fullChatInput').isVisible(),true);
 }finally{await context.close();}});
test('Product owner route and recovery stay scoped to the active account',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   const profile={title:'ખાનગી ડ્રાફ્ટ',description:'Private details',category:'cars',locationLabel:'Ahmedabad',basePrice:10,isSold:false,storeId:null,photos:[]};
   window.ownerReads=[];
   window.productWrites=[];
   window.binding=mountProductIntegration({enabled:true,root:document,makeRequestId:()=> 'private-save',
    readProfile:async()=>profile,
    ports:{
     owner:(body,{session})=>{ownerReads.push({uid:session.uid,...body});return session.uid==='seller'?{ok:true,id:'draft-one',revision:1,profile,published:false,publicationRevision:0,receipt:null}:{ok:false,code:'DENIED'};},
     save:(body,{session})=>{productWrites.push({uid:session.uid,...body});return {ok:false,code:'OUTCOME_UNKNOWN'};},
     list:()=>({ok:true,items:[{id:'public-one',kind:'product',revision:1,title:'જાહેર ફોન',description:'Public listing',category:'cars',locationLabel:'Ahmedabad',basePrice:100,isSold:false,storeId:null}],nextCursor:null})
    }});
   await binding.navigate('owner','draft-one');
  });
  const form=page.locator('#sellWizardPage');
  assert.equal(await form.isVisible(),false);
  assert.equal(await page.evaluate(()=>ownerReads.length),0);
  await page.evaluate(()=>binding.setSession({uid:'seller',sessionId:'shared-fixture-id'}));
  assert.equal(await form.isVisible(),true);
  assert.equal(await page.locator('#adTitle').inputValue(),'ખાનગી ડ્રાફ્ટ');
  const save=page.locator('#productSaveDraft');
  await save.focus();
  await save.press('Enter');
  await page.waitForFunction(()=>binding.model.snapshot().command.canRetry);
  assert.equal(await page.evaluate(()=>history.state.oldxProductRecovery.requestId),'private-save');
  const switched=await page.evaluate(async()=>{
   const switching=binding.setSession({uid:'other',sessionId:'shared-fixture-id'});
   const hidden=document.getElementById('sellWizardPage').style.display==='none';
   const cleared=document.getElementById('adTitle').value==='';
   await switching;
   return {hidden,cleared};
  });
  assert.deepEqual(switched,{hidden:true,cleared:true});
  assert.equal(await form.isVisible(),false);
  assert.equal(await page.evaluate(()=>ownerReads.some(read=>read.uid==='other'&&read.requestId!==null)),false);
  assert.equal(await page.evaluate(()=>history.state.oldxProductRecovery??null),null);
  await page.evaluate(()=>binding.setSession({uid:'seller',sessionId:'seller-new'}));
  assert.equal(await form.isVisible(),true);
  await page.evaluate(()=>window.dispatchEvent(new Event('offline')));
  assert.equal(await page.locator('#adTitle').inputValue(),'');
  assert.equal(await page.locator('#fullChatMessages').textContent(),'');
  await page.evaluate(()=>window.dispatchEvent(new Event('online')));
  await page.evaluate(()=>binding.setSession(null));
  assert.equal(await form.isVisible(),false);
  assert.equal(await page.locator('#adTitle').inputValue(),'');
  await page.evaluate(()=>binding.navigate('search'));
  assert.match(await page.locator('#productGrid button').textContent(),/જાહેર ફોન/);
  assert.equal(await page.evaluate(()=>productWrites.length),1);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});
test('refresh restores exact owner Unicode and lost acknowledgement receipt without another write',async()=>{const {context,page,boot}=await fixture(320,'gu');try{
 const title='મૂળ हिन्दी Cafe\u0301',description='Seller original e\u0301 ગુજરાતી';await page.locator('#adTitle').fill(title);await page.locator('#adDesc').fill(description);await page.locator('#adPrice').fill('19.25');await page.evaluate(()=>fixtureLoseAck());await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().command.canRetry);assert.ok(await page.evaluate(()=>history.state.oldxProductRecovery.requestId));
 await page.reload();await boot('hi');assert.equal(await page.locator('#adTitle').inputValue(),title);assert.equal(await page.locator('#adDesc').inputValue(),description);assert.equal(await page.evaluate(()=>binding.model.snapshot().owner.revision),1);assert.equal(await page.evaluate(()=>history.state.oldxProductRecovery??null),null);await page.locator('#adDesc').fill(description+' edited');await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===2);
 await page.reload();await boot('en');assert.equal(await page.locator('#adTitle').inputValue(),title);assert.equal(await page.locator('#adDesc').inputValue(),description+' edited');assert.equal(await page.evaluate(()=>binding.model.snapshot().owner.revision),2);
 }finally{await context.close();}});

for(const [width,locale] of [[320,'gu'],[375,'hi'],[375,'en']])test('shared main host Product Store Provider navigation and direct restoration '+width,async()=>{
 const {context,page,boot}=await fixture(width,locale);
 try{
 const storeId=await page.evaluate(async()=>{binding.destroy();history.replaceState(null,'','/fixture');const saved=await fixturePort('store.save',{requestId:'host-store',id:null,expectedRevision:0,publication:'publish',profile:{name:'Shared Store',description:'Public Store',category:'cars',locationLabel:'Ahmedabad',photos:['data:image/jpeg;base64,YQ==']}});return saved.id;});
 async function bootHost(){await page.evaluate(async()=>{binding.destroy();const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs'),{createProviderHost}=await import('/features/service-providers/host-integration.mjs');window.providerRoutes=[];window.providerSessions=[];const providers=createProviderHost({enabled:true,inbox:{changeScope(){},setSession:v=>providerSessions.push(v)},openPage:v=>providerRoutes.push(v)});window.host=mountMarketplaceHost({enabled:true,root:document,providers,product:{ports:Object.fromEntries(['save','archive','list','detail','owner','open','send','read','inbox','inboxPage','thread'].map(op=>[op,(body,ctx)=>window.publicPorts[op]?window.publicPorts[op](body,ctx):fixturePort(op,body)])),getCategory:()=> 'cars',readPhotoReferences:async()=>[]},store:{ports:{save:body=>fixturePort('store.save',body),...Object.fromEntries(['owner','detail','list'].map(op=>[op,(body,ctx)=>window.publicPorts[op]?window.publicPorts[op](body,ctx):fixturePort(op,body)]))},getCategory:()=> 'cars',readPhotoReferences:async()=>[]}});await host.setSession({uid:'seller',sessionId:'shared'});});}
 await bootHost();
 // Search should restore the known #search route and focus the real input.
 await page.evaluate(async()=>host.product.navigate('search'));
 assert.equal(await page.evaluate(()=>location.hash),'#search');
 assert.equal(await page.locator('#searchInput').evaluate(n=>document.activeElement===n),true);
  // A normal Sell entry does not require a Store; the linked Store flow remains below.
  await page.evaluate(async()=>host.product.navigate('sell'));
  assert.equal(await page.evaluate(()=>location.hash),'#sell');
  assert.equal(await page.locator('#productStoreDraftNotice').isVisible(),false);

 await page.evaluate(async()=>{history.pushState(null,'','#store');await host.restoreRoute();});
 const catalog=(await import('../../features/i18n/catalogs/'+locale+'.mjs')).default;
 assert.equal(await page.locator('#trustedStoreAddProduct').textContent(),catalog['market.store.addProduct']);
 await page.locator('#trustedStoreAddProduct').click();
 assert.equal(await page.evaluate(()=>location.hash),'#sell');
 assert.equal(await page.locator('#productStoreDraftNotice').isVisible(),true);
 assert.equal(await page.locator('#productStoreDraftNotice').textContent(),catalog['market.product.storeLinked']);
 await page.locator('#adTitle').fill('મૂળ Cafe\u0301');
 await page.locator('#adDesc').fill('Original seller text');
 await page.locator('#adPrice').fill('10');
 await page.locator('#productSaveDraft').click();
 await page.waitForFunction(()=>host.product.model.snapshot().owner?.revision===1);
 const linked=await page.evaluate(()=>fixturePort('owner',{kind:'product',id:'browser-product',requestId:null}));
 assert.equal(linked.profile.storeId,storeId);
 await page.evaluate(profile=>fixturePort('save',{requestId:'host-product',id:'browser-product',
  expectedRevision:1,publication:'publish',profile:{...profile,isSold:true}}),linked.profile);
 await page.evaluate(()=>host.go('home'));
 await page.locator('#productGrid button').click();await page.waitForFunction(()=>document.querySelector('#productStoreLink').hidden===false);await page.locator('#productStoreLink').click();await page.waitForFunction(()=>document.querySelector('#storePublicWrap h2')?.textContent==='Shared Store');await page.locator('#storePublicWrap button').click();await page.waitForFunction(()=>document.querySelector('#detailTitle').textContent==='મૂળ Cafe\u0301');assert.equal(await page.locator('#storePage').isVisible(),false);
 await page.evaluate(()=>{
  window.storeRestorations=0;
  const port=window.publicPorts.detail;
  window.publicPorts={...window.publicPorts,detail:(body,context)=>{
   if(body.kind==='store')window.storeRestorations++;
   return port(body,context);
  }};
 });
 await page.goBack();
 await page.waitForFunction(()=>document.querySelector('#storePublicWrap h2')?.textContent==='Shared Store');
 assert.equal(await page.evaluate(()=>window.storeRestorations),1,'Back restores the Store through a single trusted read');
 await page.goForward();await page.waitForFunction(()=>document.querySelector('#detailTitle').textContent==='મૂળ Cafe\u0301');await page.reload();await boot(locale);await bootHost();assert.equal(await page.locator('#detailTitle').textContent(),'મૂળ Cafe\u0301');
 await page.evaluate(()=>host.go('home'));await page.locator('#trustedStoreBrowse').click();assert.equal(await page.evaluate(()=>location.hash),'#stores');await page.waitForFunction(()=>document.querySelector('#homeStoresGrid button'));await page.reload();await boot(locale);await bootHost();await page.waitForFunction(()=>document.querySelector('#homeStoresGrid button'));await page.locator('#homeStoresGrid button').click();await page.waitForFunction(()=>document.querySelector('#storePublicWrap h2'));
 await page.evaluate(()=>host.go('home'));await page.locator('#homeServicesPreviewSection a[href*="mode=website"]').click();assert.deepEqual(await page.evaluate(()=>providerRoutes.at(-1)),{page:'service-preview.html',hash:'#services'});await page.evaluate(()=>{history.pushState(null,'','#provider/sp_public');return host.restoreRoute();});assert.deepEqual(await page.evaluate(()=>providerRoutes.at(-1)),{page:'service-preview.html',hash:'#provider/sp_public'});assert.equal(await page.evaluate(()=>host.go('conversation',{providerId:'sp_public',enquiryId:'enquiry'})),true);assert.deepEqual(await page.evaluate(()=>providerRoutes.at(-1)),{page:'service-conversation-preview.html',hash:'#conversation/buyer/sp_public/enquiry'});

 await page.evaluate(async()=>{history.pushState(null,'','#edit-browser-product');await host.restoreRoute();});
 await page.locator('#adTitle').fill('Edited Gujarati ગુજરાતી हिन्दी');
 await page.locator('#productSaveDraft').click();
 await page.waitForFunction(()=>host.product.model.snapshot().owner?.revision===3);
 const edited=await page.evaluate(()=>fixturePort('owner',{kind:'product',id:'browser-product',requestId:null}));
 assert.equal(edited.profile.storeId,storeId);
 assert.equal(edited.profile.isSold,true);
 assert.equal(edited.profile.title,'Edited Gujarati ગુજરાતી हिन्दी');
 await page.evaluate(()=>host.go('home'));
 assert.equal(await page.locator('#productGrid button').count(),1);
 assert.match(await page.locator('#productGrid button').textContent(),/મૂળ Cafe/);
 await page.evaluate(id=>host.go('store',id),storeId);
 assert.equal(await page.locator('#storePublicWrap button').count(),1);
 assert.match(await page.locator('#storePublicWrap button').textContent(),/મૂળ Cafe/);
 const published=await page.evaluate(profile=>fixturePort('save',{requestId:'host-publish-edit',id:'browser-product',
  expectedRevision:3,publication:'publish',profile}),edited.profile);
 assert.equal(published.id,'browser-product');
 await page.evaluate(()=>host.go('home'));
 assert.equal(await page.locator('#productGrid button').count(),1);
 assert.match(await page.locator('#productGrid button').textContent(),/Edited Gujarati/);
 await page.evaluate(id=>host.go('store',id),storeId);
 assert.equal(await page.locator('#storePublicWrap button').count(),1);
 assert.match(await page.locator('#storePublicWrap button').textContent(),/Edited Gujarati/);
 await page.evaluate(async()=>{history.pushState(null,'','#edit-browser-product');await host.restoreRoute();});
 await page.locator('#productWithdraw').click();
 await page.waitForFunction(()=>host.product.model.snapshot().owner?.revision===5);
 await page.evaluate(()=>host.go('home'));
 assert.equal(await page.locator('#productGrid button').count(),0);
 await page.evaluate(id=>host.go('store',id),storeId);
 assert.equal(await page.locator('#storePublicWrap button').count(),0);
 assert.equal(await page.evaluate(()=>host.go('store','missing-store')),false);
 assert.equal(await page.locator('#storePublicWrap h2').count(),0);
 await page.evaluate(async id=>{
  const detail=window.publicPorts.detail;
  let failOnce=true;
  window.publicPorts={...window.publicPorts,detail:(body,context)=>{
   if(body.kind==='store'&&failOnce){failOnce=false;return {ok:false,code:'UNAVAILABLE'};}
   return detail(body,context);
  }};
  await host.go('store',id);
 },storeId);
 const reload=page.locator('#trustedStoreReload');
 assert.equal(await reload.textContent(),catalog['market.store.reloadPublic']);
 await reload.press('Enter');
 await page.waitForFunction(()=>document.querySelector('#storePublicWrap h2')?.textContent==='Shared Store');
 assert.equal(await reload.isHidden(),true);
 await page.waitForFunction(()=>document.activeElement===document.querySelector('#storePublicWrap h2'));
 assert.equal(await page.evaluate(()=>location.hash),'#store-'+storeId);
 await page.evaluate(async()=>{history.pushState(null,'','#store');await host.restoreRoute();});
 await page.evaluate(()=>host.setSession(null));assert.equal(await page.locator('#trustedStoreAddProduct').isVisible(),false);assert.equal(await page.locator('#productStoreDraftNotice').isVisible(),false);assert.equal(await page.locator('#fullChatMessages').textContent(),'');assert.equal(await page.evaluate(()=>providerSessions.at(-1)),null);await page.evaluate(()=>host.destroy());
 }finally{await context.close();}
});

test('existing owner draft controls use composed Auth command bridge and clear on logout',async()=>{
 const {context,page}=await fixture(320,'gu');try{
 await page.evaluate(async()=>{binding.destroy();const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs'),{mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');let listener;const user={uid:'seller',getIdToken:async()=> 'fixture.token.only'};window.bridgeAuth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged:fn=>{listener=fn;return ()=>{};}};window.bridgeLogout=()=>{bridgeAuth.currentUser=null;listener(null);};window.bridge=createFirebaseMarketplaceIntegration({enabled:true,auth:bridgeAuth,makeSessionId:()=> 'browser-composed',onSession:s=>binding.setSession(s),sendCommand:async(op,body,ctx)=>{if(ctx.credential!=='fixture.token.only')throw Error('missing token');const {kind,...input}=body;const result=await fixturePort(op,op==='owner'?body:input);return result.ok?{status:200,body:result}:{status:403,body:{ok:false,error:{code:result.code}}};}});window.binding=mountProductIntegration({enabled:true,root:document,ports:bridge.product,getCategory:()=> 'cars',readPhotoReferences:async()=>[],makeRequestId:()=> 'browser-composed-save'});listener(user);binding.show('sellWizardPage');});
 await page.locator('#adTitle').fill('ગુજરાતી private draft');await page.locator('#adDesc').fill('હિન્દી हिन्दी');await page.locator('#adPrice').fill('10');await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);await page.evaluate(()=>binding.model.loadOwner(binding.model.snapshot().owner.id));assert.equal(await page.locator('#adTitle').inputValue(),'ગુજરાતી private draft');await page.evaluate(()=>bridgeLogout());await page.waitForFunction(()=>document.querySelector('#adTitle').value==='');assert.equal(await page.evaluate(()=>binding.model.snapshot().owner),null);assert.deepEqual(await page.evaluate(()=>Object.keys(localStorage)),[]);
 }finally{await context.close();}
});

test('opt-in unified host owns existing Inbox nodes across Product rerenders and shared logout',async()=>{const {context,page}=await fixture(320,'gu');try{await page.evaluate(async()=>{binding.destroy();const next=document.createElement('button');next.id='productInboxNext';document.getElementById('inboxModal').append(next);const badge=document.createElement('span');badge.id='inboxBadgeCount';document.body.append(badge);const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');let session;const user={uid:'seller',getIdToken:async()=> 'seller.fixture.token'},auth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged(fn){fn(user);return ()=>{};}};window.inboxBridge=createFirebaseMarketplaceIntegration({enabled:true,auth,onSession:value=>session=value,sendInboxPage:async(op,body,{credential})=>{if(op!=='page'||credential!=='seller.fixture.token'||body.limit!==20)throw Error('Invalid scope');return {status:200,body:{ok:true,snapshotId:'one',nextCursor:'next-page',totalUnread:20,items:Array.from({length:20},(_,i)=>({kind:i%2?'provider':'product',threadId:'e'+i,providerId:i%2?'p':null,title:'Thread '+i,preview:'Private preview',unreadCount:1,readSequence:0,lastSequence:1,lastMessageAtMillis:100-i}))}};}});window.host=mountMarketplaceHost({enabled:true,inbox:inboxBridge.inbox});await host.setSession(session);host.product.show('sellWizardPage');});await page.locator('#productOwnerInbox').click();assert.equal(await page.locator('#inboxConversationsList button').count(),20);await page.evaluate(()=>host.product.model.changeScope());assert.equal(await page.locator('#productInboxNext').isEnabled(),true);assert.equal(await page.locator('#inboxConversationsList button').count(),20);assert.equal(await page.locator('#inboxBadgeCount').textContent(),'20');await page.evaluate(()=>host.setSession(null));assert.equal(await page.locator('#inboxConversationsList button').count(),0);await page.evaluate(()=>host.destroy());assert.equal(await page.evaluate(()=>document.documentElement.dataset.oldxUnifiedInbox??null),null);}finally{await context.close();}});

for(const [width,locale] of [[320,'gu'],[375,'hi'],[375,'en']])test('authenticated Product DOM acknowledges scanned cursor and clears on logout '+locale,async()=>{const {context,page}=await fixture(width,locale);try{await page.evaluate(async locale=>{binding.destroy();const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');window.reconciledReads=[];window.reconciledAcks=[];const thread={id:'reconciled',productId:'product',productRevision:1,revision:21,role:'buyer'};const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');const {loadTranslator}=await import('/features/i18n/i18n.mjs');const t=await loadTranslator(locale);const user={uid:'buyer',getIdToken:async()=> 'buyer.fixture.token'};let session;const auth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged(fn){fn(user);return ()=>{};}};const reads={read:r=>{reconciledReads.push(r.afterSequence);return {ok:true,thread,messages:r.afterSequence===0?[]:[{sequence:21,senderRole:'seller',text:'મૂળ हिन्दी visible'}],throughSequence:r.afterSequence===0?20:21,hasMore:r.afterSequence===0,readReceipt:r.afterSequence===0?'empty-receipt':'last-receipt'};},acknowledge:r=>{reconciledAcks.push(r.readReceipt);return {ok:true,status:'advanced',readSequence:r.readReceipt==='empty-receipt'?20:21};}};window.chatBridge=createFirebaseMarketplaceIntegration({enabled:true,auth,readStateEnabled:true,onSession:value=>session=value,sendProductConversation:async(op,body,{credential})=>{if(credential!=='buyer.fixture.token')throw Error('Invalid scope');return {status:200,body:reads[op](body)};}});window.binding=mountProductIntegration({enabled:true,root:document,translate:key=>t.t(key),readStateEnabled:true,reconciledHistoryEnabled:true,ports:chatBridge.product});await binding.setSession(session);binding.show('fullChatPage');await binding.model.loadThread(thread);},locale);await page.waitForFunction(()=>reconciledAcks.includes('empty-receipt'));assert.equal(await page.locator('#fullChatMessages').textContent(),'');await page.locator('#productHistoryNext').click();await page.waitForFunction(()=>reconciledAcks.includes('last-receipt'));assert.deepEqual(await page.evaluate(()=>reconciledReads),[0,20]);assert.equal(await page.locator('#fullChatMessages').textContent(),'મૂળ हिन्दी visible');assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);await page.evaluate(()=>binding.setSession(null));assert.equal(await page.locator('#fullChatMessages').textContent(),'');}finally{await context.close();}});

test('Product Inbox reopens overlapping history and refreshes the server badge',async()=>{
 const {context,page,boot}=await fixture(320,'gu');
 try{
  const {reconciledProductCursorAcceptance}=await import('../integration/reconciled-product-cursor-cases.mjs');
  const db=fakeFirestoreSdk(),f=await reconciledProductCursorAcceptance({sdk:db.sdk,db:db.db,seed:db.seed,get:db.get,namespace:'BrowserProductOverlap'});
  f.session('seller');f.clock(6);
  assert.equal((await f.chat.send({threadId:f.threadId,requestId:'browser-overlap-six',expectedRevision:5,text:'નવો हिन्दी message'})).status,'sent');
  const http=createProductConversationHttp({enabled:true,readStateEnabled:true,reconciledHistoryEnabled:true,
   verifyFirebaseToken:token=>['buyer.fixture.token','foreign.fixture.token'].includes(token)?{uid:token.split('.')[0]}:null,
   consumeRateLimit:()=>({allowed:true}),createRepository:({authenticate})=>createIsolatedProductConversationRepository({...f.base,authenticate,reconciledHistoryEnabled:true})});
  await page.exposeFunction('overlapChat',(operation,body,credential)=>http.handle(operation,{method:'POST',headers:{authorization:'Bearer '+credential,'content-type':'application/json'},body:JSON.stringify(body)}));
  await page.exposeFunction('overlapInbox',async(body,credential)=>{
   f.session(credential.split('.')[0]);const result=await f.index.page(body);
   return {status:result.ok?200:403,body:result};
  });
  const install=()=>page.evaluate(async()=>{
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   const {mountUnifiedInbox}=await import('/features/chat/unified-inbox-dom.mjs');
   const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');
   for(const [tag,id] of [['span','inboxBadgeCount'],['button','productInboxNext']]){
    const node=document.createElement(tag);node.id=id;document.body.append(node);
   }
   document.getElementById('inboxModal').style.display='block';
   let notify,session;
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:null,onIdTokenChanged(fn){notify=fn;return ()=>{};}};
   const bridge=createFirebaseMarketplaceIntegration({enabled:true,auth,readStateEnabled:true,onSession:value=>session=value,
    sendProductConversation:(op,body,{credential})=>overlapChat(op,body,credential),
    sendInboxPage:(_op,body,{credential})=>overlapInbox(body,credential)});
   window.chat=mountProductIntegration({enabled:true,readStateEnabled:true,reconciledHistoryEnabled:true,ports:bridge.product,
    openInbox:()=>{document.getElementById('inboxModal').style.display='flex';return unified.open();}});
   window.unified=mountUnifiedInbox({...bridge.inbox,openConversation:row=>{
    document.getElementById('inboxModal').style.display='none';return chat.navigate('thread',row.threadId);
   }});
   window.switchOverlapAccount=async uid=>{
    auth.currentUser=uid?{uid,getIdToken:async()=>uid+'.fixture.token'}:null;notify(auth.currentUser);
    await Promise.all([chat.setSession(session),unified.setSession(session)]);
   };
   await switchOverlapAccount('buyer');
  });
  await install();
  assert.equal(await page.locator('#inboxBadgeCount').textContent(),'1');
  await page.locator('#inboxConversationsList button[data-conversation-kind=product]').click();
  await page.waitForFunction(()=>document.querySelector('#inboxBadgeCount').textContent==='0',null,{timeout:5000});
  assert.match(await page.locator('#fullChatMessages').textContent(),/નવો हिन्दी message/);
  const backToInbox=page.locator('[onclick="closeFullChatPage()"]');
  assert.equal(await backToInbox.isVisible(),true,'trusted Product Chat must expose its mobile Back control');
  await backToInbox.click();
  assert.equal(await page.locator('#fullChatPage').isVisible(),false);
  assert.equal(await page.locator('#inboxModal').isVisible(),true);
  assert.equal(await page.locator('#fullChatMessages').textContent(),'');
  await page.locator('#inboxConversationsList button[data-conversation-kind=product]').click();
  await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('નવો हिन्दी message'));
  await page.goBack();assert.equal(await page.locator('#fullChatMessages').textContent(),'');
  await page.goForward();await page.waitForFunction(()=>document.querySelector('#fullChatMessages').textContent.includes('નવો हिन्दी message'));
  await page.reload();await boot('gu');await install();
  assert.match(await page.locator('#fullChatMessages').textContent(),/નવો हिन्दी message/);
  await page.waitForFunction(()=>document.querySelector('#inboxBadgeCount').textContent==='0');
  await page.evaluate(()=>switchOverlapAccount('foreign'));
  assert.equal(await page.locator('#fullChatMessages').textContent(),'');
  assert.equal(await page.locator('#inboxConversationsList [data-conversation-kind]').count(),0);
  assert.equal(await page.locator('#inboxConversationsList [data-inbox-retry]').count(),1);
  assert.equal(await page.locator('#inboxBadgeCount').textContent(),'?');
  await page.evaluate(()=>switchOverlapAccount(null));
  assert.equal(await page.locator('#inboxConversationsList button').count(),0);
  assert.equal(await page.locator('#inboxBadgeCount').textContent(),'');
 }finally{await context.close();}
});

for(const [width,locale] of [[320,'gu'],[375,'hi'],[375,'en']])test('Product page binds scoped quarantine upload and approved photo display '+locale,async()=>{
 const {context,page}=await fixture(width,locale);page.setDefaultTimeout(5000);
 try{
  const png='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg==';
  await page.evaluate(async({png,locale})=>{
   binding.destroy();
   const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   const t=await (await import('/features/i18n/i18n.mjs')).loadTranslator(locale);
   const imageId='product_photo_1234567890',bytes=Uint8Array.from(atob(png),c=>c.charCodeAt(0));
   const profile={id:'media-product',kind:'product',revision:2,title:'Photo product',description:'ગુજરાતી हिन्दी',category:'cars',locationLabel:'Ahmedabad',basePrice:10,isSold:false,storeId:null};
   let notify,revision=0;window.mediaUploads=0;window.mediaSaves=[];window.mediaApproved=false;
   const user={uid:'seller',getIdToken:async()=> 'seller.fixture.token'};
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged(fn){notify=fn;return ()=>{};}};
   window.mediaBridge=createFirebaseMarketplaceIntegration({enabled:true,auth,onSession:s=>binding.setSession(s),
    sendCommand:async(op,body)=>{if(op!=='save')throw Error('Unexpected command');mediaSaves.push(body.profile.photos);return {status:200,body:{ok:true,status:'saved',id:profile.id,revision:++revision,generation:1}};},
    sendRead:async()=>({status:200,body:{ok:true,profile}}),
    productMedia:{
     sendUpload:async(intent,upload,ctx)=>{
      if(ctx.credential!=='seller.fixture.token'||intent.parentId!==profile.id||intent.expectedParentRevision!==1||upload.length!==bytes.length)throw Error('Wrong upload scope');
      mediaUploads++;return {status:202};
     },
     sendCommand:async op=>op==='status'?{status:200,body:{ok:true,state:'quarantined',parentRevision:1,imageId}}:{status:403},
     readManifest:async()=>mediaApproved?{ok:true,parentId:profile.id,parentRevision:2,photoRevision:1,photos:[{imageId,derivativeId:'safe',version:1}]}:{ok:false},
     readBytes:async()=>({ok:true,bytes,headers:{'Content-Type':'image/png'}})
    }});
   window.binding=mountProductIntegration({enabled:true,ports:mediaBridge.product,media:mediaBridge.productMedia,translate:t.t,getCategory:()=> 'cars'});
   notify(user);binding.show('sellWizardPage');
  },{png,locale});
  await page.locator('#adTitle').fill('Photo product');await page.locator('#adDesc').fill('ગુજરાતી हिन्दी');await page.locator('#adPrice').fill('10');
  await page.locator('#productSaveDraft').click();
  await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===1);
  await page.locator('#adImages').setInputFiles({name:'not.png',mimeType:'image/png',buffer:Buffer.from('not an image')});
  assert.equal(await page.locator('.oldx-photo-workflow [data-photo-action=upload]').count(),0);
  await page.locator('#adImages').setInputFiles({name:'real.png',mimeType:'image/png',buffer:Buffer.from(png,'base64')});
  await page.locator('#productSaveDraft').click();assert.equal(await page.evaluate(()=>mediaSaves.length),1);
  const upload=page.locator('.oldx-photo-workflow [data-photo-action=upload]');
  await upload.click();await page.waitForFunction(()=>mediaUploads===1);await upload.click();
  await page.waitForFunction(()=>document.querySelector('.oldx-photo-workflow [data-photo-action=upload]')?.disabled);
  assert.equal(await page.evaluate(()=>mediaUploads),1);
  await page.locator('#productSaveDraft').click();await page.waitForFunction(()=>binding.model.snapshot().owner?.revision===2);
  assert.deepEqual(await page.evaluate(()=>mediaSaves),[[],[{kind:'managed',imageId:'product_photo_1234567890'}]]);
  await page.evaluate(()=>binding.navigate('product','media-product'));
  const images=page.locator('#productDetailView img[src^="blob:"]');
  assert.equal(await images.count(),0);
  await page.evaluate(async()=>{await binding.navigate('home');mediaApproved=true;await binding.navigate('product','media-product');});
  await images.waitFor();assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  await page.evaluate(()=>{mediaBridge.destroy();binding.destroy();});
  await page.waitForFunction(()=>!document.querySelector('#productDetailView img[src^="blob:"]'));
 }finally{await context.close();}
});

test('opt-in Product host opens Sell through the existing wizard and saves through scoped Auth',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   history.replaceState(null,'','/fixture#sell');
   const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');
   const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');
   let notify,session;window.prepared=0;window.commands=[];
   const user={uid:'seller',getIdToken:async()=> 'seller.fixture.token'};
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:null,onIdTokenChanged(fn){notify=fn;return ()=>{};}};
   const bridge=createFirebaseMarketplaceIntegration({enabled:true,auth,onSession:value=>session=value,
    makeSessionId:()=> 'sell-fixture',sendRead:(op,body)=>fixturePort('public.'+op,body),
    sendCommand:async(op,{kind,...body},ctx)=>{
     if(kind!=='product'||ctx.credential!=='seller.fixture.token')throw Error('Missing trusted scope');
     commands.push({op,body});
     const result=await fixturePort(op,body);
     return result.ok?{status:200,body:result}:{status:403,body:{ok:false,error:{code:result.code}}};
    }});
   window.prepareSellWizard=()=>{prepared++;};
   window.host=mountMarketplaceHost({enabled:true,product:{ports:bridge.product,getCategory:()=> 'cars',
    readPhotoReferences:async()=>[],makeRequestId:()=> 'sell-draft'}});
   window.signInFixture=()=>{auth.currentUser=user;notify(user);return host.setSession(session);};
   window.signOutFixture=()=>{auth.currentUser=null;notify(null);return host.setSession(session);};
   await host.restoreRoute();
  });
  assert.equal(await page.locator('#sellWizardPage').isVisible(),false);
  assert.equal(await page.evaluate(()=>prepared),0);
  await page.evaluate(()=>signInFixture());
  assert.equal(await page.locator('#sellWizardPage').isVisible(),true);
  assert.equal(await page.evaluate(()=>prepared),1);
  await page.locator('#adTitle').fill('ખાનગી draft');
  await page.locator('#adDesc').fill('મૂળ हिन्दी');
  await page.locator('#adPrice').fill('10');
  await page.locator('#productSaveDraft').click();
  await page.waitForFunction(()=>host.product.model.snapshot().owner?.revision===1);
  assert.equal(await page.evaluate(()=>commands[0].body.expectedRevision),0);
  assert.equal(await page.evaluate(()=>commands[0].body.id),null);
  await page.evaluate(()=>location.hash='sell');
  await page.waitForFunction(()=>prepared===2);
  await page.evaluate(()=>location.hash='search');
  await page.waitForFunction(()=>document.activeElement.id==='searchInput');
  await page.goBack();
  await page.waitForFunction(()=>prepared===3);
  assert.equal(await page.locator('#adTitle').inputValue(),'');
  assert.equal(await page.evaluate(()=>host.product.model.snapshot().owner),null);
  await page.evaluate(()=>signOutFixture());
  assert.equal(await page.locator('#sellWizardPage').isVisible(),false);
  assert.equal(await page.evaluate(()=>commands.length),1);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('trusted Product Chat offers long-press and keyboard message privacy with scoped unblock',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.addStyleTag({content:'#fullChatPage{flex-direction:column}#fullChatPage .hidden{display:none}'});
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   const thread={id:'privacy',productId:'product',productRevision:1,revision:2,role:'buyer'};
   let blocked=false,deleted=false;
   window.privacyCalls=[];
   window.binding=mountProductIntegration({enabled:true,root:document,readStateEnabled:true,
    reconciledHistoryEnabled:true,visibilityEnabled:true,deleteForEveryoneEnabled:true,blockEnabled:true,
    makeRequestId:()=> 'privacy-'+privacyCalls.length,ports:{
     blockState:()=>({ok:true,blocked,revision:2}),
     thread:()=>blocked?{ok:false,code:'DENIED'}:{ok:true,thread},
     read:()=>({ok:true,thread,messages:[
      {sequence:1,senderRole:'seller',text:'Received text'},
      ...(deleted?[]:[{sequence:2,senderRole:'buyer',text:'Sent text'}]),
     ],throughSequence:2,hasMore:false,readReceipt:'receipt'}),
     acknowledge:()=>({ok:true,status:'unchanged',readSequence:2}),
     changeVisibility:body=>{privacyCalls.push(body);deleted=true;return {ok:true,status:'changed'};},
     changeBlock:body=>{privacyCalls.push(body);blocked=body.blocked;return {ok:true,status:'changed'};}
    }});
   await binding.setSession({uid:'buyer',sessionId:'privacy-session'});
   await binding.navigate('thread','privacy');
  });
  assert.equal(await page.locator('#chatSellerName').textContent(),'market.product.conversation');
  for(const id of ['chatSellerPhoto','chatOnlineDot','chatUserStatus']){
   assert.equal(await page.locator('#'+id).isVisible(),false);
  }
  const received=page.locator('#fullChatMessages [data-sender-role=seller]');
  await received.getByRole('button',{name:'market.chatOptions'}).press('Enter');
  assert.equal(await received.getByRole('button',{name:'market.provider.deleteMessageForEveryone'}).count(),0);
  await received.getByRole('button',{name:'market.provider.hideMessage'}).press('Escape');
  const sent=page.getByText('Sent text',{exact:true});
  await sent.scrollIntoViewIfNeeded();
  const box=await sent.boundingBox();
  assert.equal(await sent.evaluate(node=>{
   const rect=node.getBoundingClientRect();
   return document.elementFromPoint(rect.x+rect.width/2,rect.y+rect.height/2)===node;
  }),true);
  await page.mouse.move(box.x+box.width/2,box.y+box.height/2);
  await page.mouse.down();
  const remove=page.getByRole('button',{name:'market.provider.deleteMessageForEveryone'});
  await remove.waitFor();
  await page.mouse.up();
  page.once('dialog',dialog=>dialog.accept());
  await remove.click();
  await page.waitForFunction(()=>privacyCalls.length===1&&binding.model.snapshot().statuses.read==='ready');
  assert.equal(await sent.count(),0);
  for(const label of ['market.provider.block','market.provider.unblock']){
   page.once('dialog',dialog=>dialog.accept());
   await page.getByRole('button',{name:label,exact:true}).click();
   if(label==='market.provider.block'){
    await page.getByRole('button',{name:'market.provider.unblock',exact:true}).waitFor();
    assert.equal(await page.locator('#fullChatMessages').textContent(),'');
    assert.equal(await page.locator('#chatSendButton').isDisabled(),true);
   }
  }
  await page.getByText('Received text',{exact:true}).waitFor();
  assert.deepEqual(await page.evaluate(()=>privacyCalls.map(call=>call.action??call.blocked)),['delete_for_everyone',true,false]);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('account request panel is opt-in and retries only the verified owner request',async()=>{
 const context=await browser.newContext({viewport:{width:320,height:850}});
 try{
  const page=await context.newPage();
  await context.route(origin+'/account-fixture',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><body></body>'}));
  await page.goto(origin+'/account-fixture');
  const start=source.indexOf('<section id="accountDataRequests"'),end=source.indexOf('</section>',start)+10;
  await page.setContent(source.slice(start,end));
  assert.equal(await page.getByRole('button',{name:'Request account deletion'}).isVisible(),false);
  await page.evaluate(async()=>{
   const {mountAccountDataRequests}=await import('/features/privacy/account-data-requests.mjs');
   const {createFirebaseMarketplaceIntegration}=await import('/features/marketplace/firebase-integration.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const catalog=await loadTranslator('en');
   let observe,session;
   const user={uid:'owner',getIdToken:async()=> 'owner.fixture.token'};
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:user,onIdTokenChanged(fn){observe=fn;return ()=>{};}};
   window.accountCalls=[];window.freshAccountAuth=false;
   const row={requestId:'a'.repeat(64),type:'deletion',status:'received'};
   const bridge=createFirebaseMarketplaceIntegration({enabled:true,auth,makeSessionId:()=> 'scope',onSession:value=>session=value,
    accountDataRequests:{enabled:true,reauthenticate:()=>freshAccountAuth,sendRequest:async(op,body,{credential})=>{
     if(credential!=='owner.fixture.token')throw new Error('Unexpected credential');
     accountCalls.push({op,body});
     if(op==='list')return {status:200,body:{ok:true,items:[row],nextCursor:null}};
     if(accountCalls.length===1)throw new Error('Lost response');
     if(accountCalls.length===2)return {status:429,body:{ok:false,error:{code:'RATE_LIMITED'}}};
     return {status:202,body:{ok:true,request:row}};
    }}});
   const panel=mountAccountDataRequests({...bridge.accountDataRequests,translate:key=>catalog.t(key),
    makeRequestId:()=> 'synthetic_account_request'});
   observe(user);panel.setSession(session);
   window.logoutAccountFixture=()=>{auth.currentUser=null;observe(null);panel.changeScope();};
  });
  const deletion=page.getByRole('button',{name:'Request account deletion'});
  page.once('dialog',dialog=>dialog.dismiss());
  await deletion.click();
  assert.deepEqual(await page.evaluate(()=>accountCalls),[]);
  page.once('dialog',dialog=>dialog.accept());
  await deletion.click();
  await page.getByText('Sign in again, then retry the same request.').waitFor();
  assert.deepEqual(await page.evaluate(()=>accountCalls),[]);
  await page.evaluate(()=>{freshAccountAuth=true;});
  await page.getByRole('button',{name:'Retry same request'}).click();
  await page.getByText('The outcome is unclear. Retry the same request.').waitFor();
  await page.getByRole('button',{name:'Retry same request'}).click();
  await page.waitForFunction(()=>accountCalls.length===2);
  await page.getByText('The outcome is unclear. Retry the same request.').waitFor();
  assert.equal(await deletion.isDisabled(),true);
  await page.getByRole('button',{name:'Retry same request'}).click();
  await page.getByText('Request received',{exact:true}).waitFor();
  const calls=await page.evaluate(()=>accountCalls);
  assert.deepEqual(calls,[0,1,2].map(()=>({op:'create',body:{type:'deletion',idempotencyKey:'synthetic_account_request'}})));
  await page.getByRole('button',{name:'View requests'}).click();
  await page.locator('#accountDataRequests li').waitFor();
  assert.equal(await page.locator('#accountDataRequests li').textContent(),'Account deletion — Request received');
  await page.evaluate(()=>logoutAccountFixture());
  assert.equal(await page.locator('#accountDataRequests li').count(),0);
  assert.equal(await deletion.isVisible(),false);
 }finally{await context.close();}
});

test('trusted website entry point binds guest discovery, Product drafts, Provider sessions and logout',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountFirebaseMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');
   const {createProviderHost}=await import('/features/service-providers/host-integration.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const {t}=await loadTranslator('gu');
   let notify;
   const user={uid:'seller',getIdToken:async()=> 'seller.fixture.token'};
   const auth={app:{options:{projectId:'oldx-staging'}},currentUser:null,
    onIdTokenChanged(fn){notify=fn;fn(null);return ()=>{window.unsubscribed=true;};}};
   window.hostCalls=[];
   const firebase={auth,
    async sendProviderCommand(op,_body,{credential}){
     hostCalls.push(['provider',op,credential]);
     return {status:200,body:{ok:true}};
    },
    makeSessionId:()=> 'website-entry-session',
    sendRead:(op,body,context)=>{
     hostCalls.push(['public',op,context.credential??null]);
     return fixturePort('public.'+op,body);
    },
    async sendCommand(op,{kind,...body},context){
     hostCalls.push([kind,op,context.credential]);
     const result=await fixturePort(op,body);
     return {status:result.ok?200:403,body:result};
    }};
   if(mountFirebaseMarketplaceHost({firebase})!==null)throw Error('Explicit opt-in required');
   history.replaceState(null,'','/fixture');
   function bindProviders({provider}){
    return createProviderHost({enabled:true,publicPage:{
     async setSession(session){
      if(session)await provider.owner.load({}, {session});
     }
    }});
   }
   window.website=mountFirebaseMarketplaceHost({enabled:true,firebase,translate:t,bindProviders,
    product:{getCategory:()=> 'cars',readPhotoReferences:async()=>[],makeRequestId:()=> 'entry-draft'}});
   window.websiteAuth=active=>{auth.currentUser=active?user:null;notify(auth.currentUser);};
  });
  await page.waitForFunction(()=>hostCalls.some(([kind,op])=>kind==='public'&&op==='list'));
  assert.ok((await page.evaluate(()=>hostCalls)).every(([, ,credential])=>credential===null));
  await page.evaluate(()=>websiteAuth(true));
  await page.waitForFunction(()=>hostCalls.some(([kind])=>kind==='provider'));
  assert.deepEqual(await page.evaluate(()=>hostCalls.find(([kind])=>kind==='provider')),
   ['provider','owner.bootstrap','seller.fixture.token']);
  await page.evaluate(()=>website.product.navigate('sell'));
  await page.locator('#adTitle').fill('ગુજરાતી draft');
  await page.locator('#adDesc').fill('Private draft');
  await page.locator('#adPrice').fill('125');
  await page.locator('#productSaveDraft').click();
  await page.waitForFunction(()=>website.product.model.snapshot().owner?.revision===1);
  assert.deepEqual(await page.evaluate(()=>hostCalls.find(([kind])=>kind==='product')),
   ['product','save','seller.fixture.token']);
  await page.evaluate(()=>websiteAuth(false));
  await page.waitForFunction(()=>!website.product.model.snapshot().authenticated);
  assert.equal(await page.locator('#sellWizardPage').isVisible(),false);
  assert.equal(await page.locator('#adTitle').inputValue(),'');
  await page.evaluate(()=>website.destroy());
  assert.equal(await page.evaluate(()=>unsubscribed),true);
  assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('trusted Product and Store Maps handoff follows only the approved public revision',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const {t}=await loadTranslator('gu');
   window.locationReads=[];
   const readPublicLocation=async scope=>{
    locationReads.push(scope);
    return scope.kind==='product'
     ?{...scope,precision:'approximate',latitudeE6:23020000,longitudeE6:72570000}
     :{...scope,precision:'exact',latitudeE6:23022500,longitudeE6:72571400};
   };
   const list=()=>({ok:true,items:[],nextCursor:null});
   window.mapsHost=mountMarketplaceHost({enabled:true,
    product:{translate:t,readPublicLocation,ports:{list,detail:({id})=>({ok:true,profile:{
     id,kind:'product',revision:1,title:'Public Product',description:'Public listing',category:'cars',
     locationLabel:'Broad area',basePrice:10,isSold:false,storeId:null}})}},
    store:{translate:t,readPublicLocation,ports:{list,detail:({id})=>({ok:true,profile:{
     id,kind:'store',revision:2,name:'Public Store',description:'Public store',category:'cars',locationLabel:'Broad area'}})}}});
   await mapsHost.go('product','listing');
  });
  const productLink=page.locator('#detailNavigateBtn');
  await productLink.waitFor();
  assert.equal(await productLink.textContent(),'અંદાજિત સ્થાનનો માર્ગ જુઓ');
  assert.equal(await page.locator('#detailMiniMap').isHidden(),true);
  assert.equal(new URL(await productLink.getAttribute('href')).searchParams.get('destination'),'23.020000,72.570000');
  await page.evaluate(()=>mapsHost.go('store','shop'));
  const storeLink=page.locator('#storePublicWrap a');
  await storeLink.waitFor();
  assert.equal(new URL(await storeLink.getAttribute('href')).searchParams.get('destination'),'23.022500,72.571400');
  assert.equal(await productLink.getAttribute('href'),null);
  assert.deepEqual(await page.evaluate(()=>locationReads),[
   {kind:'product',id:'listing',revision:1},{kind:'store',id:'shop',revision:2}
  ]);
  assert.deepEqual(remote,[]);
  await page.evaluate(()=>mapsHost.destroy());
 }finally{await context.close();}
});

test('seller consent controls and Maps handoff revalidate the trusted public revision',async()=>{
 const {context,page,remote}=await fixture(320,'gu');
 try{
  await page.evaluate(async()=>{
   binding.destroy();
   const {mountMarketplaceHost}=await import('/features/marketplace/host-integration.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const {t}=await loadTranslator('gu');
   window.locationReads=[];window.consentWrites=[];window.liveLocation=true;
   const list=()=>({ok:true,items:[],nextCursor:null});
   const detail=input=>{
    if(Object.hasOwn(input,'revision')){
     locationReads.push(input);
     return liveLocation?{ok:true,location:{...input,precision:'approximate',
      latitudeE6:23020000,longitudeE6:72570000}}:{ok:false};
    }
    return {ok:true,profile:{kind:'product',id:input.id,revision:2,title:'Public item',
     description:'Public listing',category:'cars',locationLabel:'Public area',basePrice:10,isSold:false,storeId:null}};
   };
   window.locationHost=mountMarketplaceHost({enabled:true,product:{
    translate:t,publicLocationEnabled:true,getCategory:()=> 'cars',readPhotoReferences:async()=>[],
    approvedLocationChoices:[{destinationId:'pickup',label:'Reviewed pickup',exactAllowed:true}],
    makeRequestId:()=>crypto.randomUUID(),ports:{list,detail,save(body){
     consentWrites.push(body.profile.locationConsent);
     return {ok:true,id:'item',revision:body.expectedRevision+1};
    }}
   }});
   await locationHost.setSession({uid:'seller',sessionId:'session'});
   await locationHost.product.navigate('sell');
  });
  const picker=page.getByLabel('મંજૂર જાહેર સ્થળ');
  const exact=page.getByRole('checkbox',{name:'માલ લેવાનું ચોક્કસ જાહેર સ્થળ બતાવો'});
  await picker.selectOption('pickup');
  assert.equal(await exact.isChecked(),false);
  await page.locator('#adTitle').fill('Draft');
  await page.locator('#adDesc').fill('Description');
  await page.locator('#adPrice').fill('120');
  await page.locator('#productSaveDraft').click();
  await page.waitForFunction(()=>consentWrites.length===1);
  await exact.check();
  await page.locator('#productSaveDraft').click();
  await page.waitForFunction(()=>consentWrites.length===2);
  assert.deepEqual(await page.evaluate(()=>consentWrites),[
   {destinationId:'pickup',exact:false},{destinationId:'pickup',exact:true}]);
  await page.evaluate(()=>locationHost.go('product','item'));
  const directions=page.getByRole('button',{name:'અંદાજિત સ્થાનનો માર્ગ જુઓ'});
  await directions.waitFor();
  assert.equal(await directions.getAttribute('href'),null);
  await page.evaluate(()=>{liveLocation=false;});
  await directions.press('Enter');
  await page.waitForFunction(()=>locationReads.length===2&&document.getElementById('detailNavigateBtn').hidden);
  assert.deepEqual(await page.evaluate(()=>locationReads),Array(2).fill({kind:'product',id:'item',revision:2}));
  assert.deepEqual(remote,[]);
  await page.evaluate(()=>locationHost.destroy());
 }finally{await context.close();}
});

test('Privacy V1 profile cancels an owned request and downloads private bytes after reauthentication',async()=>{
 const context=await browser.newContext({viewport:{width:320,height:850},acceptDownloads:true});
 try{
  const page=await context.newPage();
  await page.route(origin+'/privacy-fixture',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><body></body>'}));
  await page.goto(origin+'/privacy-fixture');
  const start=source.indexOf('<section id="accountDataRequests"'),end=source.indexOf('</section>',start)+10;
  await page.setContent(source.slice(start,end));
  await page.evaluate(async()=>{
   const {mountAccountDataRequests}=await import('/features/privacy/account-data-requests.mjs');
   const {loadTranslator}=await import('/features/i18n/i18n.mjs');
   const {t}=await loadTranslator('en');
   let cancelled=false;
   window.privacyCalls=[];
   const deletion={requestId:'a'.repeat(64),type:'deletion',status:'received'};
   const example={requestId:'b'.repeat(64),type:'export',status:'completed'};
   window.privacy=mountAccountDataRequests({enabled:true,processingEnabled:true,maxExportBytes:512,translate:t,
    reauthenticate(type){privacyCalls.push('fresh:'+type);return true;},
    execute(op,input,{session}){
     if(session?.uid!=='owner')throw Error('Wrong scope');
     privacyCalls.push(op);
     if(op==='list')return {status:200,body:{ok:true,items:[{...deletion,status:cancelled?'cancelled':'received'},example],nextCursor:null}};
     if(op==='cancel'&&input.requestId===deletion.requestId){
      cancelled=true;
      return {status:200,body:{ok:true,request:{...deletion,status:'cancelled'}}};
     }
     if(op==='download'&&input.requestId===example.requestId)return {status:200,body:new TextEncoder().encode('{"profile":[]}')};
     throw Error('Unexpected operation');
    }});
   privacy.setSession({uid:'owner',sessionId:'session'});
  });
  await page.getByRole('button',{name:'View requests'}).click();
  await page.getByRole('button',{name:'Cancel deletion'}).click();
  await page.waitForFunction(()=>privacyCalls.filter(call=>call==='list').length===2);
  assert.equal(await page.getByRole('button',{name:'Cancel deletion'}).count(),0);
  const downloaded=page.waitForEvent('download');
  await page.getByRole('button',{name:'Download private export'}).click();
  assert.equal((await downloaded).suggestedFilename(),'bajuto-data.json');
  assert.deepEqual(await page.evaluate(()=>privacyCalls),['list','cancel','list','fresh:export','download']);
  await page.evaluate(()=>privacy.setSession(null));
  assert.equal(await page.locator('#accountDataRequests li').count(),0);
 }finally{await context.close();}
});

test('trusted category and recent cards reuse the Product port and Store navigation hides Profile',async()=>{
 const {context,page}=await fixture(320,'gu');
 try{
  const html=slice('function filterCat(catId)', 'function legacyReadCopy(');
  await page.addScriptTag({content:'let currentFilterCat="all",legacyRenders=0; function renderHomeCategories(){} function renderProducts(){legacyRenders++;}'+html});
  await page.evaluate(async()=>{
   document.body.insertAdjacentHTML('beforeend','<div id="homeCatGrid"><button type="button" onclick="filterCat(\'cars\')">Cars</button></div><section id="recentlyViewedSection"><div id="recentlyViewedGrid"></div></section><section id="profilePage">Private profile</section>');
   binding.destroy();
   const {mountProductIntegration}=await import('/features/marketplace/product-integration-dom.mjs');
   const product={id:'selected',kind:'product',revision:1,title:'Recently viewed car',description:'Public',category:'cars',locationLabel:'Area',basePrice:100,isSold:false,storeId:null};
   window.categoryCalls=[];
   window.includeRecent=true;
   window.binding=mountProductIntegration({enabled:true,readPhotoReferences:async()=>[],ports:{
    list:async body=>{categoryCalls.push(body.category);return {ok:true,items:includeRecent?[product]:[],nextCursor:null};},
    detail:async()=>({ok:true,profile:product})
   }});
   await binding.navigate('home');
  });
  await page.getByRole('button',{name:'Cars',exact:true}).click();
  await page.waitForFunction(()=>categoryCalls.join(',')===',cars');
  assert.equal(await page.evaluate(()=>legacyRenders),0);
  await page.locator('#productGrid [data-product-id]').click();
  await page.waitForFunction(()=>binding.model.snapshot().detail?.id==='selected');
  await page.evaluate(()=>binding.navigate('home'));
  await page.locator('#recentlyViewedGrid button').waitFor();
  assert.match(await page.locator('#recentlyViewedGrid').textContent(),/Recently viewed car/);
  await page.evaluate(()=>{includeRecent=false;return binding.navigate('search');});
  assert.equal(await page.locator('#recentlyViewedSection').isVisible(),false);
  await page.evaluate(async()=>{
   const {mountStoreIntegration}=await import('/features/marketplace/store-integration-dom.mjs');
   window.storeOptions={enabled:true,ports:{},readPhotoReferences:async()=>[]};
   window.store=mountStoreIntegration(storeOptions);
   document.getElementById('profilePage').style.display='block';
   await store.open('public-store');
   store=mountStoreIntegration(storeOptions);
  });
  assert.equal(await page.locator('#profilePage').isVisible(),false);
  const options=await page.locator('#trustedCatalogueCategory option').evaluateAll(nodes=>nodes.map(node=>node.value));
  assert.ok(options.length>1);
  assert.equal(new Set(options).size,options.length);
 }finally{await context.close();}
});
