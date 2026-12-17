import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {probe} from './step05-mvp-private-probe.mjs';
const project='bajuto-step05-synth',number='888378486197';
const uid='100000000000000000001',now=Date.now();
const target={project,number,uids:{client:uid,backend:uid},run:'r'+'a'.repeat(24),
 activation:'step05/activation/'+'b'.repeat(32)+'.json',
 fixture:'step05/v2/synthetic/'+'c'.repeat(32)+'.webp'};
const digest=s=>createHash('sha256').update(s).digest('hex');
const objects={activation:{generation:'1',sha256:digest('activation')},
 fixture:{generation:'2',sha256:digest('fixture')}};
function transport(actor,mode,denialStatus=403){
 const requests=[];
 const principal=(actor==='client'?'oldx-step05-v2-client':'oldx-c2-product-backend')+'@'+project+'.iam.gserviceaccount.com';
 const meta=(body)=>new Response(body,{status:200,headers:{'Metadata-Flavor':'Google'}});
 const fetch=async(url,options)=>{
  requests.push(url);
  assert.equal(options.method,'GET');
  assert.equal(options.redirect,'error');
  const u=new URL(url);
  if(u.hostname==='metadata.google.internal'){
   if(u.pathname.endsWith('/email'))return meta(principal);
   if(u.pathname.endsWith('/identity')){
    const claim={sub:uid,email:principal,aud:u.searchParams.get('audience'),iss:'https://accounts.google.com',exp:Math.floor(now/1000)+60};
    return meta('a.'+Buffer.from(JSON.stringify(claim)).toString('base64url')+'.b');
   }
   if(u.pathname.endsWith('/token'))return meta(JSON.stringify({access_token:'fake-mock-access-token'}));
  }
  assert.match(options.headers.Authorization,/^Bearer /);
  if(mode==='off-health'){
   assert.equal(u.href,'https://oldx-c2-mediator-h2ah-'+number+'.asia-south1.run.app/health');
   return Response.json({ok:true,role:'mediator',state:'OFF',productReady:false});
  }
  assert.equal(u.hostname,'storage.googleapis.com');
  if(u.searchParams.has('maxResults')||decodeURIComponent(u.pathname).endsWith('.sibling'))
   return Response.json({error:{code:denialStatus,status:denialStatus===403?'PERMISSION_DENIED':'NOT_FOUND'}},{status:denialStatus});
  return new Response(decodeURIComponent(u.pathname).endsWith(target.activation)?'activation':'fixture');
 };
 return {fetch,requests};
}
test('private health uses assigned actor metadata and exact origin',async()=>{
 const m=transport('client','off-health');
 const out=await probe({actor:'client',target,mode:'off-health',deadline:now+60000},m.fetch,()=>now);
 assert.equal(out.rows.length,1);
 assert.equal(out.rows[0].state,'OFF');
 assert.equal(out.journeyRun,false);
 assert.equal(out.independentObservationRequired,true);
 assert.equal(m.requests.length,3);
});
test('backend read probes are GET-only, reject 404 as proof',async()=>{
 const input={actor:'backend',target,objects,mode:'storage-read',deadline:now+60000};
 const m=transport('backend','storage-read');
 const out=await probe(input,m.fetch,()=>now);
 assert.equal(out.rows.filter(x=>x.outcome==='OK').length,2);
 assert.equal(out.rows.filter(x=>x.outcome==='PERMISSION_DENIED').length,4);
 assert.equal(out.writeProbesRun,false);
 await assert.rejects(probe(input,transport('backend','storage-read',404).fetch,()=>now),/STORAGE_NOT_DENIED/);
});

test('exact synthetic create modes use generation-zero and reject ambiguous denial',async()=>{
 const actorTarget={...target,uids:{...target.uids,publisher:uid}};
 const bytes=Buffer.from(JSON.stringify({claim:{purpose:'oldx.h2ah.private-rehearsal.observation.v1'},envelope:{signature:'mock'},publicKeyPem:'mock'}));
 const publication={base64:bytes.toString('base64'),sha256:digest(bytes)};
 let posts=0;
 const fake=(actor,status,kind='activation')=>async(url,opt)=>{
  const u=new URL(url),principal=(actor==='publisher'?'oldx-step05-v2-publisher':'oldx-step05-v2-client')+'@'+project+'.iam.gserviceaccount.com';
  const metadata=b=>new Response(b,{headers:{'Metadata-Flavor':'Google'}});
  if(u.hostname==='metadata.google.internal'){
   assert.equal(opt.method,'GET');
   if(u.pathname.endsWith('/email'))return metadata(principal);
   if(u.pathname.endsWith('/identity'))return metadata('a.'+Buffer.from(JSON.stringify({sub:uid,email:principal,aud:u.searchParams.get('audience'),iss:'https://accounts.google.com',exp:Math.floor(now/1000)+60})).toString('base64url')+'.b');
   if(u.pathname.endsWith('/token'))return metadata(JSON.stringify({access_token:'mock-access-token-value'}));
  }
  posts++;assert.equal(opt.method,'POST');assert.equal(u.hostname,'storage.googleapis.com');assert.equal(u.searchParams.get('ifGenerationMatch'),'0');
  assert.equal(u.searchParams.get('uploadType'),'media');
  const name=actor==='publisher'?target[kind]:target.fixture+'.denial-probe';
  const bucket=project+'-step05-'+(actor==='publisher'&&kind==='activation'?'v2':'fixtures')+'-'+number;
  assert.equal(u.searchParams.get('name'),name);assert.equal(u.pathname,'/upload/storage/v1/b/'+bucket+'/o');
  if(status===200)return Response.json({bucket,name,generation:'42',size:String(opt.body.length),contentType:opt.headers['Content-Type']});
  return Response.json({error:{code:status,status:status===403?'PERMISSION_DENIED':'NOT_FOUND'}},{status});
 };
 const input={actor:'publisher',target:actorTarget,mode:'activation-create',deadline:now+60000,publication};
 const result=await probe(input,fake('publisher',200),()=>now);
 assert.equal(result.rows[0].generation,'42');assert.equal(result.writeProbesRun,true);
 const denial={actor:'client',target:actorTarget,mode:'denied-create',deadline:now+60000};
 assert.equal((await probe(denial,fake('client',403),()=>now)).rows[0].outcome,'PERMISSION_DENIED');
 await assert.rejects(probe(denial,fake('client',404),()=>now),/STORAGE_CREATE_NOT_DENIED/);
 await assert.rejects(probe({...input,actor:'client'},fake('client',200),()=>now),/ACTOR_MODE/);
 const fixture=readFileSync(new URL('../tests/integration/fixtures/step05-synthetic-32x24.webp',import.meta.url));
 const f={...input,mode:'fixture-create',publication:{base64:fixture.toString('base64'),sha256:digest(fixture)}};
 assert.equal((await probe(f,fake('publisher',200,'fixture'),()=>now)).rows[0].generation,'42');
 await assert.rejects(probe(f,fake('publisher',412,'fixture'),()=>now),/CREATE_READBACK/);
 await assert.rejects(probe({...f,publication},fake('publisher',200,'fixture'),()=>now),/FIXTURE_PIN/);
 assert.equal(posts,5);
});
