import test from 'node:test';import assert from 'node:assert/strict';
import {createProductIntegration} from '../../features/marketplace/product-integration.mjs';
import {readExistingProductForm} from '../../features/marketplace/product-integration-dom.mjs';
import {createMarketplaceNavigation} from '../../features/marketplace/navigation-integration.mjs';
import {createIsolatedMarketplaceRepository,MARKETPLACE_TEST_SCHEMA as m} from '../../scripts/firebase-marketplace-repository.mjs';
import {createIsolatedProductConversationRepository,PRODUCT_CONVERSATION_TEST_SCHEMA as c,productConversationBlockKey} from '../../scripts/firebase-product-conversation-repository.mjs';
import {fakeFirestoreSdk} from './fake-firestore-sdk.mjs';
import {createProductConversationHttp} from '../../scripts/product-conversation-http.mjs';
const profile={title:'ગુજરાતી नमूना Product',description:'Authored text',category:'cars',locationLabel:'Ahmedabad',basePrice:123,isSold:false,storeId:null,photos:[]};
const identity=uid=>({uid,sessionId:uid+'-session'});
test('trusted Product navigation reports unavailable and only accepts its current destination',async()=>{
 const views=[];
 let finish;
 const {photos,...publicFields}=profile;
 const product=createProductIntegration({enabled:true,ports:{
  list:()=>({ok:true,items:[],nextCursor:null}),
  detail:({id})=>id==='slow'?new Promise(resolve=>{finish=resolve;}):
   id==='present'?{ok:true,profile:{...publicFields,id,kind:'product',revision:1}}:{ok:false}
 }});
 const nav=createMarketplaceNavigation({enabled:true,product,onView:view=>views.push(view)});
 assert.equal(await nav.go('product','missing'),false);
 assert.equal(views.at(-1).status,'unavailable');
 const stale=nav.go('product','slow');
 await Promise.resolve();
 assert.equal(await nav.go('product','present'),true);
 finish({ok:true,profile:{...publicFields,id:'slow',kind:'product',revision:1}});
 assert.equal(await stale,false);
 assert.deepEqual(views.at(-1),{page:'product',id:'present',status:'ready'});
 assert.equal(await nav.go('home'),true);
 assert.equal(views.at(-1).status,'ready');
});
test('Product save keeps the submitted form values while photo references resolve',async()=>{
 const fields={adTitle:'Submitted title',adDesc:'Submitted description',adDistrict:'Ahmedabad',adState:'Gujarat',adPrice:'125'};
 const root={getElementById:id=>({value:fields[id]})};
 let releasePhotos,category='cars';
 const result=readExistingProductForm({root,getCategory:()=>category,
  readPhotoReferences:()=>new Promise(resolve=>{releasePhotos=resolve;})});
 fields.adTitle='Later edit';fields.adPrice='200';category='mobiles';
 const photos=[{kind:'managed',imageId:'image_12345678901234567890'}];
 releasePhotos(photos);
 assert.deepEqual(await result,{title:'Submitted title',description:'Submitted description',
  category:'cars',locationLabel:'Ahmedabad, Gujarat',basePrice:125,isSold:false,storeId:null,photos});
});
test('Product history requires block state even without a block mutation port',async()=>{
 const thread={id:'thread',productId:'product',productRevision:1,revision:1,role:'buyer'};
 let blocked=true,threadReads=0,historyReads=0;
 const ui=createProductIntegration({enabled:true,readStateEnabled:true,reconciledHistoryEnabled:true,blockEnabled:true,
  ports:{blockState:()=>({ok:true,blocked,revision:1}),thread:()=>{threadReads++;return {ok:true,thread};},
   read:()=>{historyReads++;return {ok:true,thread,messages:[{sequence:1,senderRole:'seller',text:'Message'}],
    hasMore:false,readReceipt:'receipt'};}}});
 ui.setSession(identity('buyer'));
 await ui.loadThread(thread);
 assert.equal(historyReads,0);
 await ui.restoreThread(thread.id);
 assert.equal(threadReads,0);assert.equal(ui.snapshot().block.blocked,true);
 await ui.loadThread(thread);assert.equal(historyReads,0);
 blocked=false;await ui.restoreThread(thread.id);
 assert.equal(threadReads,1);assert.equal(historyReads,1);
 await ui.loadThread({...thread,id:'another-thread'});assert.equal(historyReads,1);
 ui.changeScope();await ui.loadThread(thread);assert.equal(historyReads,1);
});
test('Product privacy commands use scoped HTTP, hide history during retry, and retain unblock access',async()=>{
 const thread={id:'thread',productId:'product',productRevision:1,revision:2,role:'buyer'};
 const mutations=[],views=[];let blocked=false,deleted=false,reads=0,threadReads=0,blockStateAvailable=false;
 const repository={
  blockState:()=>blockStateAvailable?{ok:true,blocked,revision:2}:{ok:false,code:'OUTCOME_UNKNOWN'},
  thread:()=>{threadReads++;return blocked?{ok:false,code:'DENIED'}:{ok:true,thread};},
  read:()=>{reads++;return {ok:true,thread,messages:[
   {sequence:1,senderRole:'seller',text:'Received'},
   ...(deleted?[]:[{sequence:2,senderRole:'buyer',text:'Sent'}]),
  ],hasMore:false,throughSequence:2,readReceipt:'receipt'};},
  changeVisibility:body=>{mutations.push(body);deleted=true;return mutations.length===1?
   {ok:false,code:'OUTCOME_UNKNOWN'}:{ok:true,status:'replayed'};},
  changeBlock:body=>{mutations.push(body);blocked=body.blocked;return {ok:true,status:'changed'};},
 };
 const config={enabled:true,readStateEnabled:true,reconciledHistoryEnabled:true,
  verifyFirebaseToken:()=>({uid:'buyer'}),consumeRateLimit:()=>({allowed:true}),createRepository:()=>repository};
 const http=createProductConversationHttp({...config,legacyMutationsEnabled:true});
 const request=body=>({method:'POST',headers:{authorization:'Bearer buyer.test.token',
  'content-type':'application/json'},body:JSON.stringify(body)});
 assert.equal((await createProductConversationHttp(config).handle('blockState',request({threadId:'thread'}))).status,404);
 const ports=Object.fromEntries(Object.keys(repository).map(op=>[op,async body=>{
  const result=await http.handle(op,request(body));
  return result.body.ok?result.body:{ok:false,code:result.body.error.code};
 }]));
 let sequence=0;
 const ui=createProductIntegration({...config,visibilityEnabled:true,deleteForEveryoneEnabled:true,blockEnabled:true,
  ports,makeRequestId:()=> 'privacy-'+(++sequence),onPrivate:view=>views.push(view)});
 ui.setSession(identity('buyer'));await ui.restoreThread('thread');
 assert.equal(threadReads,0);assert.equal(reads,0);assert.equal(ui.snapshot().thread,null);
 blockStateAvailable=true;await ui.restoreThread('thread');
 await ui.deleteMessageForEveryone(1);assert.equal(mutations.length,0);
 await ui.deleteMessageForEveryone(2);assert.equal(views.at(-1),null);
 assert.equal(ui.snapshot().chatCommandCanRetry,true);
 await ui.loadThread(thread);assert.equal(reads,1);
 await ui.retry();assert.deepEqual(mutations[0],mutations[1]);
 await ui.loadThread(thread);assert.deepEqual(views.at(-1).messages.map(m=>m.sequence),[1]);
 await ui.changeBlock();assert.equal(views.at(-1),null);
 await ui.restoreThread('thread');assert.equal(ui.snapshot().block.blocked,true);
 assert.equal(ui.snapshot().thread,null);assert.equal(reads,2);
 await ui.changeBlock();await ui.restoreThread('thread');
 assert.equal(ui.snapshot().block.blocked,false);
 assert.equal(reads,3);
 ui.setSession(null);assert.equal(ui.snapshot().block,null);
});
test('existing Product UI controller composes SDK draft edit publish discover enquiry inbox reply, public/private separation',async()=>{
 const f=fakeFirestoreSdk();let uid='seller',n=0;f.seed(m.actors,uid,{uid,canWrite:true,canPublish:true,suspended:false});f.seed(m.generations,'current',{value:0});for(const actor of ['seller','buyer'])f.seed(c.actors,actor,{uid:actor,canInteract:true,suspended:false});for(const [a,b]of [['seller','buyer'],['buyer','seller']])f.seed(c.blocks,productConversationBlockKey(a,b),{blockerUid:a,blockedUid:b,blocked:false});
 const market=createIsolatedMarketplaceRepository({enabled:true,firestore:f.db,sdk:f.sdk,schema:m,authenticate:()=>({uid}),allocateId:()=> 'ui-product',issueCursor:()=>null,readCursor:()=>null}),chat=createIsolatedProductConversationRepository({enabled:true,firestore:f.db,sdk:f.sdk,schema:c,marketplaceSchema:m,authenticate:()=>({uid})});
 const ports={save:(r,o)=>market.save('product',r,o),archive:(r,o)=>market.archive('product',r,o),list:(...args)=>market.list(...args),detail:(...args)=>market.detail(...args),...Object.fromEntries(['open','send','read','inbox'].map(k=>[k,(...args)=>chat[k](...args)]))};const privateValues=[],states=[];
 const ui=createProductIntegration({enabled:true,ports,makeRequestId:()=> 'ui-'+(++n),onPrivate:v=>privateValues.push(v),onChange:v=>states.push(v)});ui.setSession(identity(uid));await ui.save(profile);await ui.save({...profile,title:'Edited authored title'});await ui.save(profile,'publish');assert.equal(ui.snapshot().owner.revision,3);uid='buyer';ui.setSession(identity(uid));await ui.discover();assert.equal(ui.snapshot().items[0].title,profile.title);await ui.openProduct('ui-product');await ui.enquire('ખાનગી private enquiry');const first=ui.snapshot().thread;await ui.loadThread(first);assert.equal(privateValues.at(-1).messages[0].text,'ખાનગી private enquiry');
 uid='seller';ui.setSession(identity(uid));assert.equal(privateValues.at(-1),null);await ui.loadInbox();assert.equal(ui.snapshot().inbox[0].id,first.id);await ui.loadThread(ui.snapshot().inbox[0]);await ui.reply('હા Yes हाँ');assert.equal(ui.snapshot().thread.revision,2);assert.equal(JSON.stringify(states).includes('private enquiry'),false);ui.clear();assert.equal(privateValues.at(-1),null);
});
test('pending uncertain commands retain original request/body, prevent duplicates and clear on account change',async()=>{
 const calls=[];let fail=true,keys=0;const ui=createProductIntegration({enabled:true,makeRequestId:()=> 'key-'+(++keys),ports:{save:async body=>{calls.push(body);return fail?{ok:false,code:'OUTCOME_UNKNOWN'}:{ok:true,id:'product',revision:1};}}});ui.setSession(identity('seller'));await ui.save(profile);await ui.save({...profile,title:'Different'});assert.equal(calls.length,1);fail=false;await ui.retry();assert.deepEqual(calls[0],calls[1]);assert.equal(keys,1);ui.setSession(identity('foreign'));assert.equal(ui.snapshot().owner,null);await ui.retry();assert.equal(calls.length,2);
});
test('session teardown publishes only signed-out snapshots without owner controls',async()=>{
 const states=[];
 const ui=createProductIntegration({enabled:true,onChange:value=>states.push(value),
  makeRequestId:()=> 'owner-save',ports:{save:async()=>({ok:true,id:'owned',revision:1})}});
 ui.setSession(identity('seller'));
 await ui.save(profile);
 assert.equal(ui.snapshot().canWithdraw,true);
 states.length=0;
 ui.clear();
 assert.ok(states.length>0);
 for(const state of states){
  assert.equal(state.authenticated,false);
  assert.equal(state.owner,null);
  assert.equal(state.canWithdraw,false);
 }
});
test('withdrawal uses the last accepted owner profile and retries the same revision and request',async()=>{
 const calls=[];
 const ui=createProductIntegration({enabled:true,makeRequestId:()=> 'withdraw-'+calls.length,ports:{
  save:async body=>{
   calls.push(body);
   return calls.length===2?{ok:false,code:'OUTCOME_UNKNOWN'}:{ok:true,id:'owned',revision:body.expectedRevision+1};
  }
 }});
 ui.setSession(identity('seller'));
 await ui.save(profile,'withdraw');
 assert.equal(calls.length,0);
 await ui.save(profile,'publish');
 assert.equal(ui.snapshot().canWithdraw,true);
 await ui.save({title:'Unsaved edit',photos:[]},'withdraw');
 assert.deepEqual(calls[1],{id:'owned',expectedRevision:1,publication:'withdraw',profile,requestId:'withdraw-1'});
 await ui.retry();
 assert.deepEqual(calls[2],calls[1]);
 assert.equal(ui.snapshot().owner.revision,2);
 ui.changeScope();
 assert.equal(ui.snapshot().canWithdraw,false);
 await ui.save(null,'withdraw');
 assert.equal(calls.length,3);
});
test('out-of-order detail/history cannot survive search, session, offline or page scope cancellation',async()=>{
 const deferred=[];let aborted=0;const ui=createProductIntegration({enabled:true,ports:{detail:(r,{signal})=>new Promise(resolve=>{signal.addEventListener('abort',()=>aborted++);deferred.push(()=>resolve({ok:true,profile:{id:r.id,kind:'product',revision:1,...Object.fromEntries(Object.entries(profile).filter(([key])=>key!=='photos'))}}));}),list:async()=>({ok:true,items:[],nextCursor:null})}});
 ui.setSession(identity('buyer'));const old=ui.openProduct('old');await Promise.resolve();await ui.discover();await old;deferred[0]();assert.equal(aborted,1);assert.equal(ui.snapshot().detail,null);ui.setOnline(false);assert.deepEqual(ui.snapshot().items,[]);ui.clear();
});
test('defaults off, rejects private public fields, malformed history and guest mutations',async()=>{
 let calls=0;const off=createProductIntegration({ports:{save:()=>calls++}});await off.save(profile);assert.equal(calls,0);const ui=createProductIntegration({enabled:true,ports:{save:()=>calls++,list:async()=>({ok:true,items:[{id:'p',kind:'product',revision:1,...profile,ownerUid:'private'}],nextCursor:null})}});await ui.save(profile);assert.equal(calls,0);await ui.discover();assert.deepEqual(ui.snapshot().items,[]);assert.equal(ui.snapshot().statuses.list,'unavailable');
});
test('bounded pagination resets on search scope and malformed private history fails closed',async()=>{
 const base={id:'p',kind:'product',revision:1,...profile};delete base.photos;let page=0;const privateValues=[];const ui=createProductIntegration({enabled:true,onPrivate:v=>privateValues.push(v),ports:{list:async r=>{page++;return {ok:true,items:[base],nextCursor:r.cursor?null:'bounded-cursor'};},read:async()=>({ok:true,thread:{id:'t',productId:'p',productRevision:1,revision:1,role:'buyer'},messages:[{sequence:1,senderRole:'buyer',text:'safe',ownerUid:'private'}],hasMore:false})}});ui.setSession(identity('buyer'));await ui.discover();assert.equal(ui.snapshot().nextCursor,'bounded-cursor');await ui.nextPage();assert.equal(page,2);assert.equal(ui.snapshot().nextCursor,null);await ui.loadThread({id:'t',productId:'p',productRevision:1,revision:1,role:'buyer'});assert.equal(ui.snapshot().statuses.read,'unavailable');assert.equal(privateValues.at(-1),null);ui.changeScope();assert.deepEqual(ui.snapshot().items,[]);
});
test('read deadline clears stale detail and a subsequent read can recover',async()=>{
 let wait=true;const base={id:'p',kind:'product',revision:1,...profile};delete base.photos;const ui=createProductIntegration({enabled:true,timeoutMs:5,ports:{detail:async()=>wait?new Promise(()=>{}):{ok:true,profile:base}}});await ui.openProduct('p');assert.equal(ui.snapshot().statuses.detail,'error');assert.equal(ui.snapshot().detail,null);wait=false;await ui.openProduct('p');assert.equal(ui.snapshot().detail.id,'p');
});
test('write acknowledgements cannot switch the requested Product or private conversation scope',async()=>{
 let calls=0;const ui=createProductIntegration({enabled:true,ports:{save:async()=>++calls===1?{ok:true,id:'owned',revision:1}:{ok:true,id:'foreign',revision:2}}});ui.setSession(identity('seller'));await ui.save(profile);await ui.save(profile);assert.equal(ui.snapshot().command.status,'unknown');assert.equal(ui.snapshot().owner.id,'owned');assert.equal(ui.snapshot().command.canRetry,true);
});
test('an enquiry acknowledgement for another Product cannot become the active private thread',async()=>{
 const row={id:'wanted',kind:'product',revision:1,...profile};delete row.photos;const ui=createProductIntegration({enabled:true,ports:{detail:async()=>({ok:true,profile:row}),open:async()=>({ok:true,status:'sent',thread:{id:'t',productId:'foreign',productRevision:1,revision:1,role:'buyer'}})}});ui.setSession(identity('buyer'));await ui.openProduct('wanted');await ui.enquire('Private request');assert.equal(ui.snapshot().thread,null);assert.equal(ui.snapshot().command.status,'unknown');
});

test('fresh Product draft scope preserves uncertain retry and never updates a previous owner draft',async()=>{
 const calls=[];let sequence=0,uncertain=true;
 const ui=createProductIntegration({enabled:true,makeRequestId:()=> 'draft-'+(++sequence),ports:{
  save:async body=>{calls.push(body);if(uncertain)return {ok:false,code:'OUTCOME_UNKNOWN'};
   return {ok:true,id:body.requestId,revision:1};}
 }});
 assert.equal(ui.startDraft(),false);
 ui.setSession(identity('seller'));
 assert.equal(ui.startDraft(),true);
 await ui.save(profile);
 assert.equal(ui.startDraft(),false);
 await ui.save({...profile,title:'Different draft'});
 assert.equal(calls.length,1);
 uncertain=false;await ui.retry();
 assert.deepEqual(calls[1],calls[0]);
 assert.equal(ui.snapshot().owner.id,'draft-1');
 assert.equal(ui.startDraft(),true);
 await ui.save({...profile,title:'Different draft'});
 assert.equal(calls[2].id,null);
 assert.equal(calls[2].expectedRevision,0);
 assert.equal(ui.snapshot().owner.id,'draft-2');
});

test('Store draft association is scoped to the current Product draft and never changes a pending retry',async()=>{
 const calls=[];let uncertain=true,sequence=0;
 const ui=createProductIntegration({enabled:true,makeRequestId:()=> 'linked-'+(++sequence),ports:{
  save:async body=>{calls.push(body);return uncertain?{ok:false,code:'OUTCOME_UNKNOWN'}:{ok:true,id:body.requestId,revision:1};}
 }});
 assert.equal(ui.startDraft('store-a'),false);
 ui.setSession(identity('seller'));
 assert.equal(ui.startDraft('../unsafe'),false);
 assert.equal(ui.startDraft('store-a'),true);
 assert.equal(ui.snapshot().storeLinked,true);
 await ui.save({...profile,storeId:'browser-override'});
 assert.equal(calls[0].profile.storeId,'store-a');
 assert.equal(ui.startDraft('store-b'),false);
 uncertain=false;
 await ui.retry();
 assert.deepEqual(calls[1],calls[0]);
 ui.setSession(null);
 assert.equal(ui.snapshot().storeLinked,false);
 ui.setSession(identity('other'));
 assert.equal(ui.startDraft(),true);
 await ui.save(profile);
 assert.equal(calls[2].profile.storeId,null);
});
