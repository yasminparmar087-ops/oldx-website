import {createTrustedInboxHttp} from '../../scripts/trusted-inbox-http.mjs';
import test,{before,after} from 'node:test';import assert from 'node:assert/strict';import {chromium} from 'playwright-core';import {startPreviewServer} from './preview-server.mjs';import {fakeFirestoreSdk} from '../integration/fake-firestore-sdk.mjs';import {serviceConversationFixture} from '../integration/service-conversation-acceptance.mjs';import {createProviderConversationRepository} from '../../scripts/provider-conversation-repository.mjs';import {createProviderDiscoveryCursorCodec} from '../../scripts/provider-discovery-cursor.mjs';
let server,browser,origin;before(async()=>{server=await startPreviewServer(['tests/browser/fixtures/unified-inbox.html','service-conversation-preview.html']);origin='http://127.0.0.1:'+server.address().port;browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true,args:['--no-sandbox']});});after(async()=>{await browser?.close();await new Promise(r=>server.close(r));});
for(const locale of ['gu','hi','en'])test('gated unified Inbox safe mixed rows, global badge, mobile, locale and logout '+locale,async()=>{const context=await browser.newContext({viewport:{width:320,height:800}});try{const remote=[];await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():(remote.push(r.request().url()),r.abort()));const p=await context.newPage();await p.goto(origin+'/tests/browser/fixtures/unified-inbox.html');await p.evaluate(async locale=>{const {mountUnifiedInbox}=await import('/features/chat/unified-inbox-dom.mjs'),{loadTranslator}=await import('/features/i18n/i18n.mjs');const t=await loadTranslator(locale);document.documentElement.lang=locale;const row=(kind,n)=>({kind,threadId:'t'+n,providerId:kind==='provider'?'p':null,title:'મૂળ हिन्दी '+kind,preview:'<img src=x onerror=alert(1)>',unreadCount:1,readSequence:0,lastSequence:1,lastMessageAtMillis:100-n});window.opened=[];window.binding=mountUnifiedInbox({enabled:true,translate:k=>t.t(k),openConversation:v=>opened.push(v),loadPage:()=>({ok:true,items:[row('product',1),row('provider',2)],nextCursor:null,totalUnread:9,snapshotId:'snapshot'})});await binding.setSession({uid:'buyer',sessionId:'s'});},locale);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'9');assert.equal(await p.locator('#inboxConversationsList button').count(),2);assert.equal(await p.locator('#inboxConversationsList img').count(),0);await p.locator('[data-conversation-kind=provider]').click();assert.equal((await p.evaluate(()=>opened[0])).kind,'provider');await p.evaluate(()=>document.body.style.fontSize='32px');assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);await p.evaluate(()=>binding.setSession(null));assert.equal(await p.locator('#inboxConversationsList button').count(),0);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'');assert.deepEqual(remote,[]);}finally{await context.close();}});
test('existing Provider message DOM acknowledges only delivered signed history through real repository ports',async()=>{const f=fakeFirestoreSdk(),fixture=await serviceConversationFixture({sdk:f.sdk,db:f.db,seed:f.seed,namespace:'BrowserRead'});let uid='journey-buyer';const codec=createProviderDiscoveryCursorCodec({key:new Uint8Array(32).fill(19)}),core=createProviderConversationRepository({enabled:true,readStateEnabled:true,authenticate:()=>({uid}),repository:fixture.enquiries,...codec});for(let n=1;n<=3;n++)assert.equal((await core.send({...fixture.scope,expectedRevision:n-1,expectedEnquiryRevision:0,expectedGeneration:1,requestId:'browser'+n,text:'મૂળ '+n})).ok,true);uid='journey-provider';const context=await browser.newContext({viewport:{width:320,height:800}});try{const p=await context.newPage();let lose=true;await p.exposeFunction('executeTrusted',async(op,body)=>{const r=await core[op](body);if(op==='acknowledge'&&lose){lose=false;return {ok:false,code:'OUTCOME_UNKNOWN'};}return r;});await p.goto(origin+'/service-conversation-preview.html#conversation/provider/'+fixture.scope.providerId+'/'+fixture.scope.enquiryId);await p.evaluate(async()=>{const {mountProviderConversation}=await import('/features/service-providers/private-conversation-dom.mjs');window.binding=mountProviderConversation({enabled:true,audience:'provider',messaging:{enabled:true,readStateEnabled:true,execute:(op,b)=>executeTrusted(op,b)}});await binding.setSession({uid:'journey-provider',sessionId:'s'});});await p.waitForFunction(()=>document.querySelectorAll('#messages li').length===3);await p.waitForFunction(()=>binding.model.snapshot().canRetry);await p.locator('#conversationRetryCommand').click();await p.waitForFunction(()=>!binding.model.snapshot().canRetry);await p.waitForFunction(()=>binding.model.snapshot().readAcknowledgement.status==='saved');assert.equal((await core.summary(fixture.scope)).unreadCount,0);await p.evaluate(()=>binding.setSession(null));assert.equal(await p.locator('#messages').textContent(),'');}finally{await context.close();}});

import {inboxWorkerAcceptance} from '../integration/inbox-worker-cases.mjs';test('existing Inbox UI consumes the actual trusted index pages, exact total, signed cursor and logout',async()=>{const data=fakeFirestoreSdk(),f=await inboxWorkerAcceptance({sdk:data.sdk,db:data.db,seed:data.seed,get:data.get,namespace:'BrowserNext'});f.session('buyer');const context=await browser.newContext({viewport:{width:320,height:800}});try{const p=await context.newPage();let serverUid='buyer',failNext=true;const requests=[];const http=createTrustedInboxHttp({enabled:true,verifyFirebaseToken:()=>({uid:serverUid}),consumeRateLimit:()=>({allowed:true}),createRepository:()=>({page:r=>f.index.page(r)})});await p.exposeFunction('trustedInboxPage',r=>{requests.push(r);if(r.cursor&&failNext){failNext=false;return {status:409,body:{ok:false,error:{code:'CURSOR_INVALID'}}};}return http.handle('page',{method:'POST',headers:{authorization:'Bearer fixture.test.only','content-type':'application/json'},body:JSON.stringify(r)});});await p.goto(origin+'/tests/browser/fixtures/unified-inbox.html');await p.evaluate(async()=>{const {mountUnifiedInbox}=await import('/features/chat/unified-inbox-dom.mjs');window.binding=mountUnifiedInbox({enabled:true,loadPage:r=>trustedInboxPage(r)});await binding.setSession({uid:'browser-scope',sessionId:'shared'});});assert.equal(await p.locator('#inboxConversationsList button').count(),20);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'27');await p.locator('#productInboxNext').click();await p.waitForFunction(()=>binding.model.snapshot().status==='unavailable');assert.equal(await p.locator('#inboxConversationsList [data-thread-id]').count(),0);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'?');await p.locator('[data-inbox-retry]').click();await p.waitForFunction(()=>binding.model.snapshot().status==='ready');assert.equal(requests.at(-1).cursor,null);assert.equal(requests.at(-1).snapshotId,null);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'27');await p.locator('#productInboxNext').click();await p.waitForFunction(()=>binding.model.snapshot().status==='ready');assert.equal(await p.locator('#inboxConversationsList button').count(),20);await p.locator('#productInboxNext').click();await p.waitForFunction(()=>binding.model.snapshot().status==='ready');assert.equal(await p.locator('#inboxConversationsList button').count(),1);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'27');f.session('foreign');serverUid='foreign';await p.evaluate(()=>binding.model.refresh());assert.equal(await p.locator('#inboxBadgeCount').textContent(),'?');await p.evaluate(()=>binding.setSession(null));assert.equal(await p.locator('#inboxConversationsList button').count(),0);assert.equal(await p.locator('#inboxBadgeCount').textContent(),'');}finally{await context.close();}});

test('visible Provider history pages queue signed receipts behind a delayed acknowledgment in order',async()=>{const f=fakeFirestoreSdk(),fixture=await serviceConversationFixture({sdk:f.sdk,db:f.db,seed:f.seed,namespace:'BrowserFIFO'});let uid='journey-buyer',release,blocked=true;const codec=createProviderDiscoveryCursorCodec({key:new Uint8Array(32).fill(37)}),core=createProviderConversationRepository({enabled:true,readStateEnabled:true,authenticate:()=>({uid}),repository:fixture.enquiries,...codec}),ackSequences=[];for(let n=1;n<=61;n++)assert.equal((await core.send({...fixture.scope,expectedRevision:n-1,expectedEnquiryRevision:0,expectedGeneration:1,requestId:'fifo'+n,text:'મૂળ '+n})).ok,true);uid='journey-provider';const context=await browser.newContext({viewport:{width:320,height:850}});try{const p=await context.newPage();await p.exposeFunction('fifoExecute',async(op,b)=>{if(op==='acknowledge'){ackSequences.push(codec.readCursor(b.readReceipt).throughSequence);if(blocked){blocked=false;return new Promise(resolve=>release=async()=>resolve(await core.acknowledge(b)));}}return core[op](b);});await p.goto(origin+'/service-conversation-preview.html#conversation/provider/'+fixture.scope.providerId+'/'+fixture.scope.enquiryId);await p.evaluate(async()=>{const {mountProviderConversation}=await import('/features/service-providers/private-conversation-dom.mjs');window.ackStarted=0;window.binding=mountProviderConversation({enabled:true,audience:'provider',messaging:{enabled:true,readStateEnabled:true,execute:(op,b)=>{if(op==='acknowledge')ackStarted++;return fifoExecute(op,b);}}});await binding.setSession({uid:'journey-provider',sessionId:'fifo'});});await p.waitForFunction(()=>ackStarted===1);for(const expected of [40,60]){await p.locator('#conversationHistoryNext').click();await p.waitForFunction(sequence=>binding.model.snapshot().selection?.revision===61&&Number(document.querySelector('#messages li:last-child')?.textContent?.match(/(\d+)$/)?.[1])===sequence,expected);}assert.equal((await core.summary(fixture.scope)).unreadCount,61);await release();await p.waitForFunction(()=>ackStarted===3&&binding.model.snapshot().readAcknowledgement.status==='saved');assert.equal((await core.summary(fixture.scope)).unreadCount,1);assert.deepEqual([...ackSequences],[20,40,60]);await p.evaluate(()=>binding.setSession(null));assert.equal(await p.locator('#messages').textContent(),'');}finally{await context.close();}});

test('retained Inbox viewer is read-only and clears late history when closed',async()=>{
 const page=await browser.newPage({viewport:{width:320,height:800}});
 try{
  await page.goto(origin+'/tests/browser/fixtures/unified-inbox.html');
  await page.evaluate(async()=>{
   const {mountUnifiedInbox}=await import('/features/chat/unified-inbox-dom.mjs');
   const item={kind:'provider',threadId:'enquiry',providerId:'provider',retained:true,title:'Retained history',
    preview:'',unreadCount:1,readSequence:0,lastSequence:21,lastMessageAtMillis:100};
   window.calls=[];
   window.binding=mountUnifiedInbox({enabled:true,openConversation:()=>calls.push('ordinary'),
    loadPage:()=>({ok:true,items:[item],nextCursor:null,snapshotId:'snapshot',totalUnread:1}),
    readRetainedHistory:(input,{signal})=>{
     calls.push(input);
     if(input.afterSequence===20)return new Promise(resolve=>{
      signal.addEventListener('abort',()=>calls.push('aborted'),{once:true});
      window.releaseHistory=()=>resolve({status:200,body:{ok:true,messages:[{sequence:21,sender:'self',text:'Late private text'}],throughSequence:21,hasMore:false}});
     });
     return {status:200,body:{ok:true,messages:[{sequence:1,sender:'peer',displayName:'Deleted User',
      text:'<img src=x> retained text'}],throughSequence:20,hasMore:true}};
    }});
   await binding.setSession({uid:'buyer',sessionId:'viewer'});
  });
  await page.locator('[data-thread-id=enquiry]').click();
  assert.match(await page.locator('#inboxConversationsList').textContent(),/<img src=x> retained text/);
  assert.equal(await page.locator('#inboxConversationsList img, textarea, input').count(),0);
  await page.locator('#productInboxNext').click();
  await page.waitForFunction(()=>window.releaseHistory);
  await page.evaluate(()=>{
   document.dispatchEvent(new Event('oldx:trusted-inbox-closed'));
   releaseHistory();
  });
  assert.deepEqual(await page.evaluate(()=>calls),[
   {kind:'provider',threadId:'enquiry',expectedRevision:21,afterSequence:0,limit:20},
   {kind:'provider',threadId:'enquiry',expectedRevision:21,afterSequence:20,limit:20},'aborted']);
  assert.doesNotMatch(await page.locator('#inboxConversationsList').textContent(),/private text|retained text/);
  await page.evaluate(()=>binding.setSession(null));
  assert.equal(await page.locator('[data-thread-id]').count(),0);
 }finally{await page.close();}
});

test('trusted Inbox localizes empty and offline states without an extra page read',async()=>{
 const context=await browser.newContext({viewport:{width:320,height:680}});
 try{
  const page=await context.newPage();
  await page.goto(origin+'/tests/browser/fixtures/unified-inbox.html');
  await page.evaluate(async()=>{
   const {mountUnifiedInbox}=await import('/features/chat/unified-inbox-dom.mjs');
   window.reads=0;
   window.inbox=mountUnifiedInbox({enabled:true,loadPage:async()=>{
    reads++;
    return {status:200,body:{ok:true,snapshotId:'snapshot',items:[],nextCursor:null,totalUnread:0}};
   }});
   await inbox.setSession({uid:'user',sessionId:'session'});
   document.dispatchEvent(new CustomEvent('oldx:locale-changed',{detail:{locale:'gu'}}));
  });
  const gu=(await import('../../features/i18n/catalogs/gu.mjs')).default;
  await page.getByText(gu['market.inbox.empty'],{exact:true}).waitFor();
  await page.evaluate(()=>window.dispatchEvent(new Event('offline')));
  await page.getByText(gu['market.product.offline'],{exact:true}).waitFor();
  assert.equal(await page.evaluate(()=>window.reads),1);
 }finally{await context.close();}
});
