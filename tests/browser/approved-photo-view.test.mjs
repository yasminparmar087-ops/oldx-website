import test,{before,after} from 'node:test';import assert from 'node:assert/strict';import {chromium} from 'playwright-core';import {startPreviewServer} from './preview-server.mjs';
let server,browser,origin;before(async()=>{server=await startPreviewServer([]);origin='http://127.0.0.1:'+server.address().port;browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||'/usr/bin/chromium',headless:true,args:['--no-sandbox']});});after(async()=>{await browser?.close();await new Promise(r=>server.close(r));});
for(const kind of ['product','store'])for(const locale of ['gu','hi','en'])for(const width of [320,375])test(`approved ${kind} view ${locale} ${width}px revocation and scope isolation`,async()=>{
 const context=await browser.newContext({viewport:{width,height:900}}),remote=[];try{
  await context.route('**/*',r=>{if(new URL(r.request().url()).origin!==origin){remote.push(r.request().url());return r.abort();}if(new URL(r.request().url()).pathname==='/fixture')return r.fulfill({contentType:'text/html; charset=utf-8',body:'<!doctype html><html><body><h1>મૂળ Café हिन्दी seller text</h1><div id="photos"></div></body></html>'});return r.continue();});
  const page=await context.newPage();await page.goto(origin+'/fixture');await page.evaluate(async({kind,locale})=>{
   const {mountApprovedPhotoView}=await import('/features/media/approved-photo-view.mjs'),{loadTranslator}=await import('/features/i18n/i18n.mjs');const t=await loadTranslator(locale);
   const bytes=Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg=='),c=>c.charCodeAt(0));
   window.allowed=true;window.badManifest=false;window.hold=false;window.revokeDuringRead=false;window.releases=[];window.activeBytes=0;window.revokedUrls=0;const revoke=URL.revokeObjectURL.bind(URL);URL.revokeObjectURL=url=>{revokedUrls++;revoke(url);};
   window.gallery=mountApprovedPhotoView({enabled:true,container:document.getElementById('photos'),translate:k=>t.t(k),readManifest:async r=>allowed?{ok:true,parentId:r.parentId,parentRevision:r.expectedParentRevision,photoRevision:1,photos:[{imageId:'image_12345678901234567890',derivativeId:'approved-1',version:1},...(badManifest?[{imageId:'image_22345678901234567890',derivativeId:'bad/path',version:1}]:[])]}:{ok:false},readBytes:async()=>{activeBytes++;if(hold)await new Promise(r=>releases.push(r));if(revokeDuringRead)allowed=false;return {ok:true,bytes,headers:{'Content-Type':'image/png'}};}});
   gallery.setScope({kind,parentId:'parent',expectedParentRevision:1});
  },{kind,locale});
  await page.waitForFunction(()=>document.querySelector('#photos img')?.naturalWidth>0);assert.ok((await page.locator('#photos img').getAttribute('src')).startsWith('blob:'));assert.ok(!(await page.locator('#photos img').getAttribute('alt')).includes('media.'));await page.evaluate(()=>document.dispatchEvent(new CustomEvent('oldx:locale-changed',{detail:{locale:'en'}})));await page.waitForFunction(()=>document.querySelector('#photos img')?.alt==='Approved listing photo');
  await page.evaluate(()=>{const all=[...document.querySelectorAll('body *')],sizes=all.map(n=>parseFloat(getComputedStyle(n).fontSize));all.forEach((n,i)=>n.style.fontSize=sizes[i]*2+'px');});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  if(kind==='product'&&locale==='gu'&&width===320){
   const reads=await page.evaluate(()=>activeBytes);
   await page.evaluate(()=>{badManifest=true;gallery.refresh();});
   await page.waitForFunction(()=>document.querySelector('[aria-busy]').getAttribute('aria-busy')==='false');
   assert.equal(await page.evaluate(()=>activeBytes),reads);
   assert.equal(await page.locator('#photos img').count(),0);
   await page.evaluate(()=>{badManifest=false;});
  }
  await page.evaluate(()=>{allowed=false;gallery.refresh();});await page.waitForFunction(()=>document.querySelectorAll('#photos img').length===0);assert.ok(await page.evaluate(()=>revokedUrls>0));
  await page.evaluate(()=>{allowed=true;revokeDuringRead=true;gallery.refresh();});await page.waitForFunction(()=>document.querySelector('[aria-busy]').getAttribute('aria-busy')==='false');assert.equal(await page.locator('#photos img').count(),0);
  await page.evaluate(({kind})=>{revokeDuringRead=false;allowed=true;hold=true;gallery.setScope({kind,parentId:'other-parent',expectedParentRevision:2});},{kind});await page.waitForFunction(()=>releases.length>0);
  await page.evaluate(()=>{gallery.setScope(null);for(const release of releases)release();});await page.waitForTimeout(25);assert.equal(await page.locator('#photos img').count(),0);assert.equal(await page.locator('h1').textContent(),'મૂળ Café हिन्दी seller text');assert.deepEqual(remote,[]);
 }finally{await context.close();}
});

test('off-screen gallery defers bytes, coalesces visibility, preserves fresh revocation and Android fallback',async()=>{const context=await browser.newContext({viewport:{width:375,height:650}}),page=await context.newPage();try{await context.route('**/*',r=>new URL(r.request().url()).pathname==='/deferred'?r.fulfill({contentType:'text/html',body:'<!doctype html><div style="height:3000px"></div><div id="photos"></div>'}):r.continue());await page.goto(origin+'/deferred');await page.evaluate(async()=>{const {mountApprovedPhotoView}=await import('/features/media/approved-photo-view.mjs');window.meta=0;window.bytes=0;window.allowed=true;window.build=()=>mountApprovedPhotoView({enabled:true,container:document.getElementById('photos'),readManifest:async r=>{meta++;return allowed?{ok:true,parentId:r.parentId,parentRevision:1,photoRevision:1,photos:[{imageId:'image_12345678901234567890',derivativeId:'approved',version:1}]}:{ok:false};},readBytes:async()=>{bytes++;return {ok:true,bytes:Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg=='),c=>c.charCodeAt(0)),headers:{'Content-Type':'image/png'}};}});window.gallery=build();gallery.setScope({kind:'product',parentId:'hidden',expectedParentRevision:1});});await page.waitForTimeout(100);assert.deepEqual(await page.evaluate(()=>[meta,bytes]),[0,0]);await page.evaluate(()=>{gallery.setScope(null);window.scrollTo(0,3000);});await page.waitForTimeout(50);assert.deepEqual(await page.evaluate(()=>[meta,bytes]),[0,0]);await page.evaluate(()=>gallery.setScope({kind:'product',parentId:'shown',expectedParentRevision:1}));await page.waitForFunction(()=>document.querySelector('#photos img')?.naturalWidth>0);assert.deepEqual(await page.evaluate(()=>[meta,bytes]),[2,1]);await page.evaluate(()=>{for(let i=0;i<5;i++)gallery.setScope({kind:'product',parentId:'shown',expectedParentRevision:1});});assert.deepEqual(await page.evaluate(()=>[meta,bytes]),[2,1]);await page.evaluate(()=>{allowed=false;gallery.refresh();});await page.waitForFunction(()=>!document.querySelector('#photos img'));assert.equal(await page.evaluate(()=>bytes),1);await page.evaluate(()=>{gallery.destroy();window.IntersectionObserver=undefined;allowed=true;gallery=build();gallery.setScope({kind:'store',parentId:'native-fallback',expectedParentRevision:1});});await page.waitForFunction(()=>document.querySelector('#photos img')?.naturalWidth>0);assert.equal(await page.evaluate(()=>bytes),2);}finally{await context.close();}});

test('approved photo retry repeats only the current bounded publication read',async()=>{
 const context=await browser.newContext({viewport:{width:320,height:680}});
 try{
  await context.route('**/*',route=>new URL(route.request().url()).pathname==='/retry-photo'
   ?route.fulfill({contentType:'text/html',body:'<!doctype html><div id="photos"></div>'}):route.continue());
  const page=await context.newPage();
  await page.goto(origin+'/retry-photo');
  await page.evaluate(async()=>{
   const {mountApprovedPhotoView}=await import('/features/media/approved-photo-view.mjs');
   window.calls=[];window.ready=false;
   const bytes=Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6FQAAAABJRU5ErkJggg=='),c=>c.charCodeAt(0));
   window.gallery=mountApprovedPhotoView({enabled:true,container:document.getElementById('photos'),
    readManifest:async scope=>{calls.push(scope);return ready?{ok:true,parentId:'target',parentRevision:2,photoRevision:1,
     photos:[{imageId:'image_12345678901234567890',derivativeId:'approved',version:1}]}:{ok:false};},
    readBytes:async()=>({ok:true,bytes,headers:{'Content-Type':'image/png'}})});
   gallery.setScope({kind:'product',parentId:'target',expectedParentRevision:2});
  });
  const retry=page.locator('#photos button');
  await retry.waitFor();
  assert.equal(await page.locator('#photos img').count(),0);
  await page.evaluate(()=>ready=true);
  await retry.click();
  await page.waitForFunction(()=>document.querySelector('#photos img')?.naturalWidth>0);
  assert.equal(await retry.isVisible(),false);
  const calls=await page.evaluate(()=>window.calls);
  assert.deepEqual(calls,Array.from({length:3},()=>({kind:'product',parentId:'target',expectedParentRevision:2})));
  await page.evaluate(()=>gallery.setScope(null));
  assert.equal(await retry.isVisible(),false);
  assert.equal(await page.locator('#photos img').count(),0);
 }finally{await context.close();}
});
