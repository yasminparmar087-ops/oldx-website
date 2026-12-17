// Fixed, read-only private Job probe. No write probes, signing or activation.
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
 const {actor,target,objects,mode,deadline}=input;
 check(Object.hasOwn(names,actor)&&target.project===P&&target.number===N&&
  /^[1-9][0-9]{20}$/.test(target.uids[actor])&&
  /^r[a-f0-9]{24}$/.test(target.run)&&
  /^step05\/activation\/[a-f0-9]{32}\.json$/.test(target.activation)&&
  /^step05\/v2\/synthetic\/[a-f0-9]{32}\.webp$/.test(target.fixture)&&
  ['off-health','storage-read'].includes(mode)&&Number.isSafeInteger(deadline)&&
  clock()<deadline&&deadline-clock()<=1200000,'SCOPE');
 const principal=names[actor]+'@'+P+'.iam.gserviceaccount.com';
 const request=async(url,headers={})=>{
  check(clock()+1000<deadline,'EXPIRED');
  const r=await transport(url,{method:'GET',headers,redirect:'error',cache:'no-store',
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
    check(e?.code===403&&(e.status==='PERMISSION_DENIED'||
      e.errors?.some(x=>x.reason==='forbidden'||x.reason==='insufficientPermissions')),'STORAGE_DENIAL_SHAPE');
   }
   rows.push({permission:c.list?'storage.objects.list':'storage.objects.get',
    resource:'projects/_/buckets/'+bucket(c.k)+(c.list?'':'/objects/'+object),
    http:r.status,sha256:sha(raw),outcome:c.positive?'OK':'PERMISSION_DENIED'});
  }
 }
 return {actor,subject:target.uids[actor],mode,rows,writeProbesRun:false,journeyRun:false,
  independentObservationRequired:true};
}
