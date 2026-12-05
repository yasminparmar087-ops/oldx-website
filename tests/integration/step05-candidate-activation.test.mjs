import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createFourRoleAuthority,ROLES,sha} from '../../functions/staging-marketplace/four-role/contract.mjs';
import {createFourRoleRuntime} from '../../functions/staging-marketplace/four-role/bindings.mjs';
import {bootstrapFourRole} from '../../functions/staging-marketplace/four-role/bootstrap.mjs';
import {createFourRoleServer} from '../../functions/staging-marketplace/four-role/server.mjs';
import {makeCrypto,fixtureFetch,baseTime} from './step05-h2ah-four-role-fixture.mjs';

test('v2 candidate authorization binds independent signer, observed facts and activation expiry',()=>{
 const c=makeCrypto({candidate:true}),options=c.authorityOptions(),now=()=>baseTime;
 assert.ok(createFourRoleAuthority({enabled:true,...options,now}));
 assert.equal(createFourRoleAuthority({enabled:true,...options,activation:undefined,now}),null);
 const changed=c.activationFor(options.configuration,{declarationSha256:'0'.repeat(64)});
 assert.equal(createFourRoleAuthority({enabled:true,...options,activation:changed,now}),null);
 const unobserved=c.activationFor(options.configuration,{observedAtMs:baseTime+1000});
 assert.equal(createFourRoleAuthority({enabled:true,...options,activation:unobserved,now}),null);
 const routed=c.activationFor(options.configuration,{roles:{
 ...options.activation.claim.roles,reader:{...options.activation.claim.roles.reader,candidatePercent:1}}});
 assert.equal(createFourRoleAuthority({enabled:true,...options,activation:routed,now}),null);
 const wrongRole=c.activationFor(options.configuration,{roles:{
 ...options.activation.claim.roles,reader:options.activation.claim.roles.gateway}});
 assert.equal(createFourRoleAuthority({enabled:true,...options,activation:wrongRole,now}),null);
 assert.equal(createFourRoleAuthority({enabled:true,...options,now:()=>c.policy.expiresAtMs}),null);
 const reuse=c.authorityOptions({activation:{...c.configuration.activation,
 spkiSha256:c.configuration.lifecycleApprovalKeySha256}});
 assert.equal(createFourRoleAuthority({enabled:true,...reuse,now}),null);
 for(const patch of [
 {routeOrigin:c.facts.gateway.routeOrigin},
 {origin:c.facts.gateway.origin},
 {attachments:{...c.facts.reader.attachments,config:'projects/oldx-staging/secrets/config/versions/latest'}},
 ]){
 const roles={...c.facts,reader:{...c.facts.reader,...patch}};
 assert.equal(createFourRoleAuthority({enabled:true,...c.authorityOptions({roles}),now}),null);
 }
});

test('Reader bootstrap authenticates one declared activation object before binding runtime',async()=>{
 const role='reader',c=makeCrypto({candidate:true}),o=c.authorityOptions();
 const config={...o,proposal:c.proposal};
 delete config.activation;
 const source='candidate fixture bytes',manifest={
 role,sourceRevision:c.configuration.sourceRevision,files:Object.fromEntries(
 ['functions/staging-marketplace/four-role/reader.mjs',...Array.from({length:9},(_,i)=>'scripts/test-'+i+'.mjs')]
 .map(path=>[path,sha(source)]))};
 const read=async path=>{
 if(path==='/run/oldx/config/runtime.json')return JSON.stringify(config);
 if(path==='/run/oldx/trust/controller-spki.sha256')return o.controllerSpkiSha256;
 if(path instanceof URL&&path.pathname.endsWith('/source-provenance.json'))return JSON.stringify(manifest);
 return source;
 };
 const seen=[];
 let published=false;
 const transport=async(url,init)=>{
 seen.push(url);
 if(url.endsWith('/email'))return new Response(ROLES.reader.principal,{headers:{'Metadata-Flavor':'Google'}});
 if(url.endsWith('/token'))return Response.json({access_token:'a'.repeat(45),token_type:'Bearer',expires_in:300},
 {headers:{'Metadata-Flavor':'Google'}});
 if(url.startsWith('https://storage.googleapis.com/')){
 assert.equal(url,'https://storage.googleapis.com/storage/v1/b/oldx-staging-fixture/o/step05%2Factivation%2F'+
 'a'.repeat(32)+'.json?alt=media');
 assert.equal(init.headers.authorization,'Bearer '+'a'.repeat(45));
 assert.equal(init.redirect,'error');
 return published?Response.json(o.activation):new Response(null,{status:404});
 }
 if(url.includes('/identity?'))return c.metadata(role)(url);
 if(url==='https://www.googleapis.com/oauth2/v3/certs')return c.keys();
 throw Error('UNEXPECTED_NETWORK');
 };
 const env={OLDX_H2AH_ENABLED:'true',K_REVISION:c.facts.reader.revision};
 assert.equal((await bootstrapFourRole(role,{env,read,transport,now:()=>baseTime})).ready,false);
 assert.equal(seen.length,3);
 published=true;
 const runtime=await bootstrapFourRole(role,{env,read,transport,now:()=>baseTime});
 assert.equal(runtime.ready,true);
 assert.equal(runtime.routeOrigin,c.facts.reader.routeOrigin);
 assert.equal(runtime.origin,c.facts.reader.origin);
 assert.equal(seen.filter(url=>url.startsWith('https://storage.googleapis.com/')).length,2);
});

test('candidate entrypoint stays OFF on health and loads once on the exact tagged POST',async()=>{
 const c=makeCrypto({candidate:true}),facts=c.facts.mediator;
 let reads=0,valid=true;
 const server=createFourRoleServer({role:'mediator',loadRuntime:async()=>{
 reads++;
 return {ready:true,origin:facts.origin,routeOrigin:facts.routeOrigin,isBound:()=>valid,
 fetch:async request=>Response.json({origin:new URL(request.url).origin})};
 }});
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 try{
 const base='http://127.0.0.1:'+server.address().port;
 const post=host=>fixtureFetch(base+'/api/staging/marketplace/list',{method:'POST',body:'{}',headers:{host}});
 assert.equal((await (await fetch(base+'/health')).json()).state,'OFF');
 assert.equal((await post(new URL(facts.origin).host)).status,503);
 assert.equal(reads,0);
 const taggedHost=new URL(facts.routeOrigin).host;
 const results=await Promise.all([post(taggedHost),post(taggedHost)]);
 for(const reply of results)assert.deepEqual(await reply.json(),{origin:facts.origin});
 assert.equal(reads,1);
 valid=false;
 assert.equal((await post(taggedHost)).status,503);
 assert.equal(reads,1);
 }finally{
 server.closeAllConnections();
 await new Promise(resolve=>server.close(resolve));
 }
});

test('V2 rejects lifecycle approval reusing the request signer before runtime I/O',async()=>{
 const c=makeCrypto({candidate:true}),now=()=>baseTime;
 const authority=createFourRoleAuthority({enabled:true,...c.authorityOptions({
 lifecycleApprovalKeySha256:c.policy.keyPublicSpkiSha256}),now});
 assert.ok(authority);
 let calls=0;
 const metadata=c.metadata('reader');
 const options={enabled:true,role:'reader',now,configuration:{proposal:c.proposal},
 fetchMetadata:(...args)=>{calls++;return metadata(...args);},fetchGoogleKeys:c.keys,
 fetchPrivate:async()=>{throw Error('UNEXPECTED_PRIVATE');},
 fetchKms:async()=>{throw Error('UNEXPECTED_KMS');}};
 const runtime=await createFourRoleRuntime({...options,authority});
 assert.equal(runtime.ready,false);
 assert.equal(calls,0);
 const independent=await createFourRoleRuntime({...options,authority:c.authority});
 assert.equal(independent.ready,true);
 assert.ok(calls>0);
});

test('V2 rejects regional secret resource names for Cloud Run volume attachments',()=>{
 const c=makeCrypto({candidate:true}), now=()=>baseTime;
 const roles=Object.fromEntries(Object.entries(c.facts).map(([role,facts])=>[role,{
 ...facts,attachments:Object.fromEntries(Object.entries(facts.attachments).map(([purpose,version])=>[
 purpose,version.replace('/secrets/','/locations/asia-south1/secrets/')]))}]));
 assert.equal(createFourRoleAuthority({enabled:true,...c.authorityOptions({roles}),now}),null);
});
