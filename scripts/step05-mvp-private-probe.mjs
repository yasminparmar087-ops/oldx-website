// The fixed Job entrypoint invokes probe only. The separate journey needs private client sessions.
// Run only as the reviewed workload identity; the enclosing runner must
// independently bind Job execution, provider observations and current consent.
import {createHash} from 'node:crypto';
const P='bajuto-step05-synth',N='888378486197';
const names={reader:'oldx-c2-kms-reader',backend:'oldx-c2-product-backend',
 gateway:'oldx-c2-private-gateway',mediator:'oldx-c2-web-mediator',
 client:'oldx-step05-v2-client',publisher:'oldx-step05-v2-publisher'};
const services={reader:'oldx-c2-kms-reader-h2ah',backend:'oldx-c2-backend-h2ah',
 gateway:'oldx-c2-gateway-h2ah',mediator:'oldx-c2-mediator-h2ah'};
const routes={client:['mediator'],mediator:['gateway','backend'],gateway:['backend','reader'],
 backend:['reader'],reader:['backend'],publisher:[]};
const check=(v,label)=>{if(!v)throw Error(label);};
const sha=b=>createHash('sha256').update(b).digest('hex');
const md='http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/';
async function bounded(r,limit=1048576){
 const rd=r.body?.getReader();if(!rd)return Buffer.alloc(0);
 let n=0;const chunks=[];
 try{for(;;){const {value,done}=await rd.read();if(done)break;
 n+=value.byteLength;check(n<=limit,'BODY_LIMIT');chunks.push(value);}}
 finally{await rd.cancel().catch(()=>{});}
 return Buffer.concat(chunks);
}
export async function probe(input,transport=fetch,clock=Date.now){
 const deniedByIam=e=>e?.code===403&&!e.details?.some(x=>x.reason==='BILLING_DISABLED')&&
  !e.errors?.some(x=>x.reason==='accountDisabled')&&(e.status==='PERMISSION_DENIED'||
   e.errors?.some(x=>x.reason==='forbidden'||x.reason==='insufficientPermissions'));
 const {actor,target,objects,mode,deadline,publication}=input;
 const writes=['fixture-create','activation-create','denied-create'];
 check(Object.hasOwn(names,actor)&&target.project===P&&target.number===N&&
  /^[1-9][0-9]{20}$/.test(target.uids[actor])&&
  /^r[a-f0-9]{24}$/.test(target.run)&&
  /^step05\/activation\/[a-f0-9]{32}\.json$/.test(target.activation)&&
  /^step05\/v2\/synthetic\/[a-f0-9]{32}\.webp$/.test(target.fixture)&&
  ['off-health','storage-read',...writes].includes(mode)&&Number.isSafeInteger(deadline)&&
  clock()<deadline&&deadline-clock()<=1200000,'SCOPE');
 check((mode==='off-health'&&actor!=='publisher'||mode==='storage-read'&&actor!=='client'||
  ['fixture-create','activation-create'].includes(mode)&&actor==='publisher'||mode==='denied-create'&&actor==='client')&&
  (writes.includes(mode)?objects==null:publication==null),'ACTOR_MODE');
 const {identity,meta,request}=await clientTransport(actor,target,deadline,transport,clock);
 const rows=[];
 if(mode==='off-health'){
  for(const role of routes[actor]){
   const origin='https://'+services[role]+'-'+N+'.asia-south1.run.app';
   const r=await request(origin+'/health',{Authorization:'Bearer '+await identity(origin)});
   const raw=await bounded(r,4096);
   check(r.status===200,'HEALTH_HTTP');
   const body=JSON.parse(raw);
   check(body.ok===true&&body.role===role&&body.state==='OFF'&&body.productReady===false,'HEALTH_STATE');
   rows.push({role,http:r.status,sha256:sha(raw),state:'OFF',productReady:false});
  }
 }else if(writes.includes(mode)){
  const denied=mode==='denied-create',kind=mode==='activation-create'?'activation':'fixture';
  const name=target[kind]+(denied?'.denial-probe':'');
  const bucket=P+'-step05-'+(kind==='activation'?'v2':'fixtures')+'-'+N;
  let raw,expected;
  if(denied){check(publication==null,'DENIAL_PAYLOAD');raw=Buffer.from('isolated synthetic denial probe');expected=sha(raw);}
  else{
   check(publication&&Object.keys(publication).sort().join(',')==='base64,sha256'&&
    typeof publication.base64==='string'&&publication.base64.length<=43692&&/^[a-f0-9]{64}$/.test(publication.sha256),'PUBLICATION');
   raw=Buffer.from(publication.base64,'base64');expected=publication.sha256;
   check(raw.length>0&&raw.length<=32768&&raw.toString('base64')===publication.base64&&sha(raw)===expected,'PUBLICATION_BYTES');
   if(kind==='fixture')check(expected==='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c','FIXTURE_PIN');
   else{const value=JSON.parse(raw);check(value?.claim?.purpose==='oldx.h2ah.private-rehearsal.observation.v1'&&
    typeof value?.envelope?.signature==='string'&&typeof value?.publicKeyPem==='string','ACTIVATION_SHAPE');}
  }
  await identity('urn:oldx:step05:probe:'+target.run);
  const access=JSON.parse(await meta('token')).access_token;
  check(typeof access==='string'&&access.length>10&&access.length<8192,'ACCESS_TOKEN');
  const type=denied?'application/octet-stream':kind==='activation'?'application/json':'image/webp';
  const url='https://storage.googleapis.com/upload/storage/v1/b/'+bucket+'/o?uploadType=media&name='+encodeURIComponent(name)+'&ifGenerationMatch=0';
  // No retry. External controller journals intent before starting the Job.
  const r=await request(url,{Authorization:'Bearer '+access,'Content-Type':type},raw);
  const response=await bounded(r,32768),value=JSON.parse(response);
  if(denied)check(r.status===403&&deniedByIam(value.error),'STORAGE_CREATE_NOT_DENIED');
  else check(r.status===200&&value.bucket===bucket&&value.name===name&&/^[1-9][0-9]{0,19}$/.test(value.generation)&&
   value.size===String(raw.length)&&value.contentType===type,'CREATE_READBACK');
  rows.push({permission:'storage.objects.create',resource:'projects/_/buckets/'+bucket+'/objects/'+name,http:r.status,
   sha256:sha(response),contentSha256:expected,outcome:denied?'PERMISSION_DENIED':'OK',...(denied?{}:{generation:value.generation})});
 }else{
  check(objects&&['activation','fixture'].every(k=>/^[1-9][0-9]{0,19}$/.test(objects[k]?.generation)&&
   /^[a-f0-9]{64}$/.test(objects[k]?.sha256)),'OBJECT_PINS');
  // Verify claimed metadata identity separately from the access token. Do not log either token.
  await identity('urn:oldx:step05:probe:'+target.run);
  const access=JSON.parse(await meta('token')).access_token;
  check(typeof access==='string'&&access.length>10&&access.length<8192,'ACCESS_TOKEN');
  const bucket=k=>P+'-step05-'+(k==='activation'?'v2':'fixtures')+'-'+N;
  const root=k=>'https://storage.googleapis.com/storage/v1/b/'+bucket(k)+'/o';
  const cases=[];
  const get=(k,positive,sibling=false)=>cases.push({k,positive,sibling,list:false});
  if(Object.hasOwn(services,actor))get('activation',true);
  if(actor==='backend'){
   get('fixture',true);
   for(const k of ['activation','fixture']){get(k,false,true);cases.push({k,positive:false,list:true});}
  }
  if(actor==='gateway')get('fixture',false);
  if(actor==='publisher')get('activation',false);
  for(const c of cases){
   const object=target[c.k]+(c.sibling?'.sibling':'');
   const url=c.list?root(c.k)+'?maxResults=1':
    root(c.k)+'/'+encodeURIComponent(object)+'?alt=media'+
    (c.sibling?'':'&generation='+objects[c.k].generation+'&ifGenerationMatch='+objects[c.k].generation);
   const r=await request(url,{Authorization:'Bearer '+access});
   const raw=await bounded(r);
   if(c.positive)check(r.status===200&&sha(raw)===objects[c.k].sha256,'STORAGE_CONTENT');
   else{
    check(r.status===403,'STORAGE_NOT_DENIED');
    const e=JSON.parse(raw).error;
    check(deniedByIam(e),'STORAGE_DENIAL_SHAPE');
   }
   rows.push({permission:c.list?'storage.objects.list':'storage.objects.get',
    resource:'projects/_/buckets/'+bucket(c.k)+(c.list?'':'/objects/'+object),
    http:r.status,sha256:sha(raw),outcome:c.positive?'OK':'PERMISSION_DENIED'});
  }
 }
 return {actor,subject:target.uids[actor],mode,rows,writeProbesRun:writes.includes(mode),journeyRun:false,
  independentObservationRequired:true};
}

async function clientTransport(actor,target,deadline,transport,clock){
 const principal=names[actor]+'@'+P+'.iam.gserviceaccount.com';
 const request=async(url,headers={},body)=>{
  check(clock()+1000<deadline,'EXPIRED');
  const r=await transport(url,{method:body===undefined?'GET':'POST',headers,...(body===undefined?{}:{body}),redirect:'error',cache:'no-store',
   signal:AbortSignal.timeout(Math.min(10000,deadline-clock()))});
  check(!r.redirected&&(!r.url||r.url===url),'REDIRECT');
  return r;
 };
 const meta=async path=>{
  const r=await request(md+path,{'Metadata-Flavor':'Google'});
  check(r.status===200&&r.headers.get('metadata-flavor')==='Google','METADATA');
  return (await bounded(r,16384)).toString('utf8');
 };
 check((await meta('email')).trim()===principal,'IDENTITY');
 const identity=async audience=>{
  const token=(await meta('identity?audience='+encodeURIComponent(audience)+'&format=full')).trim();
  check(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token),'TOKEN');
  const claim=JSON.parse(Buffer.from(token.split('.')[1],'base64url'));
  // Local claims are a consistency check, not independent signature validation.
  check(claim.sub===target.uids[actor]&&claim.email===principal&&claim.aud===audience&&
   claim.iss==='https://accounts.google.com'&&claim.exp*1000>clock(),'SUBJECT');
  return token;
 };
 return {identity,meta,request};
}

// Called in the client identity only. The token provider must supply short-lived
// Firebase sessions in memory. Never put a session or proof in Job args or logs.
export async function journey({target,lifecycle,proof,stop,bodies},ports,transport=fetch,clock=Date.now){
 const {run}=target,deadline=lifecycle.expiresAtMs;
 check(target.project===P&&target.number===N&&/^r[a-f0-9]{24}$/.test(run)&&
  lifecycle.runId===run&&lifecycle.startsAtMs<=clock()&&deadline>clock()&&
  deadline-lifecycle.startsAtMs<=1200000&&lifecycle.maxRequests===20&&
  lifecycle.maxSignAttempts===6&&lifecycle.maxStatusReads===24&&
  [lifecycle.declarationSha256,lifecycle.policyDigest].every(x=>/^[a-f0-9]{64}$/.test(x))&&
  [proof,stop].every(p=>typeof p==='string'&&/^[\w-]{1,5500}$/.test(p)),'JOURNEY_SCOPE');
 const origin='https://'+services.mediator+'-'+N+'.asia-south1.run.app';
 const tagged='https://oldx-step05-pilot---'+origin.slice(8);
 const id='c2_'+run+'_product';
 const phases=['save','publish','list','detail','edit','withdraw'];
 const ops=['save','save','list','detail','save','save'];
 const actors=['seller','seller','buyer','buyer','seller','seller'];
 const payloads=phases.map((phase,i)=>{
  const body=bodies[phase],json=JSON.stringify(body);
  check(body.kind==='product'&&(i===2?body.storeId===null:body.id===(i?id:null))&&
   (ops[i]!=='save'||body.profile?.storeId===null&&body.profile.locationConsent==null&&
    body.publication===['draft','publish',null,null,'draft','withdraw'][i])&&
   Buffer.byteLength(json)<=(ops[i]==='save'?32768:4096),'JOURNEY_BODY');
  return json;
 });
 const {identity,request}=await clientTransport('client',target,deadline,transport,clock);
 const headers={'Content-Type':'application/json','X-Serverless-Authorization':'Bearer '+await identity(origin),
  'x-oldx-rehearsal-client':await identity('urn:oldx:h2ah:private-rehearsal:client:'+lifecycle.declarationSha256),
  'x-oldx-rehearsal-proof':proof};
 const results=[];
 async function send(label,i,actor,status,body=payloads[i]){
  check(results.length<20&&clock()<deadline,'DISPATCH_LIMIT');
  const h={...headers};
  if(actor){
   const token=await ports.session(actor);
   check(typeof token==='string'&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token),'SESSION');
   h.Authorization='Bearer '+token;
  }
  const path=label==='stop'?'/internal/rehearsal-stop':'/api/staging/marketplace/'+ops[i];
  const before=await ports.observe(label,'before');
  await ports.intent(label,sha(body));
  const r=await request(tagged+path,h,body);
  const bytes=await bounded(r,32768);
  const after=await ports.observe(label,'after');
  check(r.status===status,'JOURNEY_HTTP');
  const data=bytes.length?JSON.parse(bytes):null;
  if(status===409)check(data?.error?.code==='STAGE_CONSUMED','LEDGER_DENIAL');
  if(status===200)check(label==='stop'?data?.allowed===true:data?.ok===true,'JOURNEY_RESULT');
  check([before,after].every(x=>/^[a-f0-9]{64}$/.test(x.stateSha256))&&
   (status===200||before.stateSha256===after.stateSha256),'DENIAL_STATE');
  // The HTTP response alone cannot distinguish an exhausted quota from
  // a replay or a stopped ledger. Require the independently observed counters.
  const n=phases.indexOf(label)+1;
  if(n||['quota','stop','stopped'].includes(label)){
   const stage=n||6,ledger=after.ledger;
   check(ledger?.state===(['stop','stopped'].includes(label)?'STOPPED':stage===6?'COMPLETE':'READY')&&
    ledger.nextStage===stage&&ledger.requests===stage&&ledger.signAttempts===stage&&
    ledger.statusReads===4*stage&&ledger.policyDigest===lifecycle.policyDigest&&
    ledger.windowEndMs===deadline,'DURABLE_COUNTERS');
  }
  if(status!==200)check(JSON.stringify(before.ledger)===JSON.stringify(after.ledger),'DENIAL_LEDGER');
  check(await ports.verify(label,data,before,after)===true,'INDEPENDENT_STATE');
  results.push({label,status,sha256:sha(bytes)});
 }
 await send('guest',0,null,403);
 await send('revoked',0,'revoked',403);
 await send('wrong-role',0,'buyer',403);
 await send('malformed',0,'seller',403,'{');
 for(let i=0;i<6;i++){
  await send(phases[i],i,actors[i],200);
  if(!i){
   await send('replay',0,'seller',409);
   await send('cross-owner',1,'buyer',403);
  }
 }
 await send('quota',5,'seller',409);
 await send('stop',0,null,200,JSON.stringify({proof:stop}));
 await send('stopped',5,'seller',409);
 return results;
}
