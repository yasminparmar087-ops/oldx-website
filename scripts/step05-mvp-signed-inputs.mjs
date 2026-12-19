// Private rehearsal input construction and verification. No private key handling.
import {canonical,sha,routeRepairIdentity} from '../functions/staging-marketplace/four-role/contract.mjs';
const P='bajuto-step05-synth',N='888378486197';
const purpose='oldx.h2ah.private-rehearsal.';
const names={reader:['oldx-c2-kms-reader','oldx-c2-kms-reader-h2ah'],
 backend:['oldx-c2-product-backend','oldx-c2-backend-h2ah'],
 gateway:['oldx-c2-private-gateway','oldx-c2-gateway-h2ah'],
 mediator:['oldx-c2-web-mediator','oldx-c2-mediator-h2ah']};
const roles=Object.keys(names);
const hex=x=>typeof x==='string'&&/^(?!0{64}$)[a-f0-9]{64}$/.test(x);
const uid=x=>typeof x==='string'&&/^[1-9][0-9]{20}$/.test(x);
const gen=x=>typeof x==='string'&&/^[1-9][0-9]{0,19}$/.test(x);
const check=(ok,label)=>{if(!ok)throw Error(label);};
const exact=(o,ks)=>o&&Object.keys(o).sort().join(',')===[...ks].sort().join(',');
const hash=x=>sha(canonical(x));
const window=(start,end)=>Number.isSafeInteger(start)&&Number.isSafeInteger(end)&&start<end&&end-start<=1200000;
function targetCheck(t){
 check(t.project===P&&t.number===N&&/^r[a-f0-9]{24}$/.test(t.run)&&hex(t.kmsSpki)&&
  exact(t.uids,[...roles,'client','publisher'])&&Object.values(t.uids).every(uid)&&
  new Set(Object.values(t.uids)).size===6&&/^step05\/activation\/[a-f0-9]{32}\.json$/.test(t.activation)&&
  /^step05\/v2\/synthetic\/[a-f0-9]{32}\.webp$/.test(t.fixture),'TARGET');
}
export function declarationInput({target,sourceRevision,facts,policy,releaseDigest,signerPins,
 fixtureGeneration,managedPhotoId,declarationStartsAtMs,startsAtMs,expiresAtMs}){
 targetCheck(target);
 check(window(startsAtMs,expiresAtMs)&&Number.isSafeInteger(declarationStartsAtMs)&&
  declarationStartsAtMs<=startsAtMs&&startsAtMs-declarationStartsAtMs<=300000&&/^[a-f0-9]{40}$/.test(sourceRevision)&&
  hex(releaseDigest)&&policy?.activationAllowed===false&&policy?.maxSignAttempts===6&&
  policy.runId===target.run&&policy.startsAtMs===startsAtMs&&policy.expiresAtMs===expiresAtMs&&
  policy.keyPublicSpkiSha256===target.kmsSpki,'POLICY_SCOPE');
 check(exact(signerPins,['controller','observation','lifecycle'])&&
  Object.values(signerPins).every(hex)&&new Set([...Object.values(signerPins),target.kmsSpki]).size===4,'SIGNER_SEPARATION');
 check(gen(fixtureGeneration)&&/^[A-Za-z0-9_-]{20,80}$/.test(managedPhotoId)&&exact(facts,roles),'FACTS');
 for(const role of roles){
  const f=facts[role],[account,service]=names[role],imageName=role==='reader'?account:service;
  const origin='https://'+service+'-'+N+'.asia-south1.run.app';
  const mounts=role==='backend'?['config','trust','cursor']:['config','trust'];
  check(exact(f,['origin','routeOrigin','principal','uid','serviceUid','revision','image','attachments'])&&
   f.origin===origin&&f.routeOrigin==='https://oldx-step05-pilot---'+origin.slice(8)&&
   f.principal===account+'@'+P+'.iam.gserviceaccount.com'&&f.uid===target.uids[role]&&
   /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(f.serviceUid)&&
   f.revision===service+'-p-'+target.run.slice(1)&&
   f.image==='asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+imageName+'@sha256:'+f.image.slice(-64)&&
   hex(f.image.slice(-64))&&f.image.split('@sha256:').length===2&&exact(f.attachments,mounts)&&
   mounts.every(k=>[P,N].some(p=>f.attachments[k]==='projects/'+p+'/secrets/oldx-step05-v2-'+k+'/versions/'+f.attachments[k].split('/').at(-1))&&
    /^[1-9][0-9]{0,18}$/.test(f.attachments[k].split('/').at(-1))),'ROLE_FACTS');
 }
 check(new Set(roles.map(r=>facts[r].serviceUid)).size===4&&new Set(roles.map(r=>facts[r].image)).size===4&&
  roles.every(r=>['config','trust'].every(k=>facts[r].attachments[k]===facts.backend.attachments[k])),'ROLE_DISTINCT');
 return {v:1,purpose:purpose+'declaration.v1',projectId:P,databaseId:'(default)',sourceRevision,
  policyDigest:sha(JSON.stringify(policy)),releaseDigest,lifecycleApprovalKeySha256:signerPins.lifecycle,
  startsAtMs:declarationStartsAtMs,expiresAtMs,network:{ingress:'internal',vpcEgress:'all-traffic',privateGoogleAccess:true,
   vpc:'projects/'+P+'/global/networks/oldx-c2-staging-private-vpc',
   subnet:'projects/'+P+'/regions/asia-south1/subnetworks/oldx-c2-staging-asia-south1'},
  roles:structuredClone(facts),activation:{bucket:P+'-step05-v2-'+N,object:target.activation,spkiSha256:signerPins.observation},
  clientPrincipal:'oldx-step05-v2-client@'+P+'.iam.gserviceaccount.com',clientUid:target.uids.client,
  runId:target.run,media:{provider:'firebase-storage',bucket:P+'-step05-fixtures-'+N,object:target.fixture,
   generation:fixtureGeneration,sha256:'22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c',
   derivativeId:'image_'+managedPhotoId,version:1,contentType:'image/webp'}};
}
// The caller must authenticate current provider readbacks independently;
// a digest or object supplied to this builder is NOT proof of observation.
export function observationInput(configuration,readbacks,observedAtMs,startsAtMs){
 check(exact(readbacks,roles)&&Number.isSafeInteger(observedAtMs)&&window(startsAtMs,configuration.expiresAtMs)&&
  configuration.startsAtMs<=observedAtMs&&observedAtMs<=startsAtMs&&startsAtMs-observedAtMs<=300000,'OBSERVATION_WINDOW');
 const records={};
 for(const role of roles){
  const f=configuration.roles[role],r=readbacks[role];
  check(exact(r,['serviceUid','revision','readbackSha256','ingress','invokerIamDisabled','oldPercent','candidatePercent','oldRevision'])&&
   r.serviceUid===f.serviceUid&&r.revision===f.revision&&hex(r.readbackSha256)&&r.ingress==='internal'&&
   r.invokerIamDisabled===false&&r.oldPercent===100&&r.candidatePercent===0&&
   r.oldRevision!==r.revision&&r.oldRevision.startsWith(names[role][1]+'-')&&
   /^[a-z0-9-]{1,63}$/.test(r.oldRevision),'OBSERVATION_DRIFT');
  records[role]={...r,factsSha256:hash(f)};
 }
 check(new Set(Object.values(records).map(r=>r.readbackSha256)).size===4,'OBSERVATION_RECEIPTS');
 return {v:1,purpose:purpose+'observation.v1',declarationSha256:hash(configuration),observedAtMs,
  startsAtMs,expiresAtMs:configuration.expiresAtMs,roles:records};
}
export function lifecycleInput(configuration,observation,published){
 check(observation.declarationSha256===hash(configuration)&&observation.startsAtMs>=configuration.startsAtMs&&window(observation.startsAtMs,observation.expiresAtMs)&&
  observation.expiresAtMs===configuration.expiresAtMs&&exact(published,['bucket','object','generation','sha256'])&&
  published.bucket===configuration.activation.bucket&&published.object===configuration.activation.object&&
  gen(published.generation)&&hex(published.sha256),'ACTIVATION_READBACK');
 return {v:1,purpose:purpose+'lifecycle.v1',declarationSha256:hash(configuration),observationSha256:hash(observation),
  activation:structuredClone(published),policyDigest:configuration.policyDigest,releaseDigest:configuration.releaseDigest,
  runId:configuration.runId,sellerUid:'synthetic-c2-'+configuration.runId+'-seller',buyerUid:'synthetic-c2-'+configuration.runId+'-buyer',
  mediaSha256:configuration.media.sha256,maxProducts:1,maxPhotos:1,maxSignAttempts:6,maxStatusReads:24,maxRequests:20,
  startsAtMs:observation.startsAtMs,expiresAtMs:observation.expiresAtMs};
}

// Signing contexts keep private keys outside the runner. Only canonical public
// SPKIs and signatures cross this boundary. Authenticating custody remains an
// operator responsibility before unlocking any context.
import {createPublicKey,verify} from 'node:crypto';
function publicPin(pem){
 check(typeof pem==='string'&&pem.length<=8192&&pem.startsWith('-----BEGIN PUBLIC KEY-----\n'),'PUBLIC_ONLY');
 const key=createPublicKey(pem),bits=key.asymmetricKeyDetails?.modulusLength;
 check(key.asymmetricKeyType==='rsa'&&bits>=2048&&bits<=4096&&
  key.asymmetricKeyDetails.publicExponent===65537n&&key.export({type:'spki',format:'pem'})===pem,'PUBLIC_KEY');
 return sha(key.export({type:'spki',format:'der'}));
}
export function releaseInput({target,facts,managedPhotoId,startsAtMs,expiresAtMs,sourceRevision,repairRevision},evidence){
 targetCheck(target);
 check(exact(evidence,['identity','iam','media','cleanup','security','rollback'])&&
  Object.values(evidence).every(hex)&&window(startsAtMs,expiresAtMs),'RELEASE_EVIDENCE');
 const select=k=>Object.fromEntries(['mediator','gateway','backend'].map(r=>[r,facts[r][k]]));
 const runId=target.run;
 // Field order matches createC2EnabledReleaseControl's copyRecord calls.
 const contract={v:1,purpose:'oldx.c2.enabled-product.synthetic.v1',runId,projectId:P,databaseId:'(default)',
  startsAtMs,expiresAtMs,principals:select('principal'),images:select('image'),
  evidence:Object.fromEntries(['identity','iam','media','cleanup','security','rollback'].map(k=>[k,evidence[k]])),
  limits:{maxRequests:20,maxActors:2,maxProducts:1,maxPhotos:1},
  actors:{seller:'synthetic-c2-'+runId+'-seller',buyer:'synthetic-c2-'+runId+'-buyer'},managedPhotoId};
 if(repairRevision!==undefined)
  contract.evidence.identity=routeRepairIdentity(sourceRevision,repairRevision,evidence.identity);
 return {contract,releaseDigest:sha(JSON.stringify(contract))};
}

export async function signedRehearsal(input,ports,clock=Date.now){
 input=structuredClone(input);
 const {publicKeys,signerPins,proposal,evidence,target}=input;
 check(exact(publicKeys,['controller','observation','lifecycle','kms'])&&
  Object.entries(publicKeys).every(([role,pem])=>publicPin(pem)===(role==='kms'?target.kmsSpki:signerPins[role])),'CUSTODY_PIN');
 const {contract,releaseDigest}=releaseInput(input,evidence);
 const configuration=declarationInput({...input,releaseDigest});
 check(sha(JSON.stringify(ports.policyFor(proposal)))===configuration.policyDigest,'PROPOSAL_DRIFT');
 const fresh=()=>check(clock()>=configuration.startsAtMs&&clock()<configuration.expiresAtMs,'SIGNING_WINDOW');
 async function envelope(role,value){
  fresh();
  const bytes=Buffer.from(canonical(value));
  const signature=await ports.sign(role,Buffer.from(bytes));
  check(Buffer.isBuffer(signature)&&verify('RSA-SHA256',bytes,publicKeys[role],signature),'SIGNATURE');
  fresh();
  return {payload:bytes.toString('base64url'),signature:signature.toString('base64url')};
 }
 const config={configuration,envelope:await envelope('controller',configuration),
  controllerPublicKeyPem:publicKeys.controller,lifecycleApproval:{publicKeyPem:publicKeys.lifecycle,
   publicKeySha256:signerPins.lifecycle},kmsPublicKeyPem:publicKeys.kms,proposal,releaseContract:contract};
 if(input.repairRevision!==undefined)config.identityEvidence=evidence.identity;
 const raw=Buffer.from(JSON.stringify(config));
 check(raw.length<=65536,'CONFIG_SIZE');
 const readbacks=await ports.attachAndObserve(raw,signerPins.controller,structuredClone(configuration.roles));
 const observation=observationInput(configuration,readbacks,clock(),contract.startsAtMs);
 const activation={claim:observation,envelope:await envelope('observation',observation),publicKeyPem:publicKeys.observation};
 const bytes=Buffer.from(JSON.stringify(activation)),digest=sha(bytes);
 check(bytes.length<=32768,'ACTIVATION_SIZE');
 const published=await ports.publishAndObserve({base64:bytes.toString('base64'),sha256:digest});
 check(published.sha256===digest,'PUBLICATION_DRIFT');
 const lifecycle=lifecycleInput(configuration,observation,published);
 const encode=async claim=>Buffer.from(JSON.stringify(await envelope('lifecycle',claim))).toString('base64url');
 const proof=await encode(lifecycle);
 const stop=await encode({v:1,purpose:purpose+'stop.v1',declarationSha256:hash(configuration),
  lifecycleSha256:hash(lifecycle),activationGeneration:lifecycle.activation.generation,runId:target.run,
  expiresAtMs:lifecycle.expiresAtMs});
 return {configuration,proof,stop,lifecycle,activation};
}

// Private subprocess protocol used only by candidate_batch. Credentials never
// cross this pipe. The caller returns signatures from isolated signing contexts.
export async function signingExchange(){
 const {createInterface}=await import('node:readline');
 const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
 const it=lines[Symbol.asyncIterator]();
 const read=async()=>{
  const line=await it.next();
  check(!line.done&&line.value.length<=262144,'EXCHANGE_INPUT');
  return JSON.parse(line.value);
 };
 const ask=(step,value)=>{
  process.stdout.write(JSON.stringify({step,value})+'\n');
  return read();
 };
 try{
  const input=await read();
  targetCheck(input.target);
  const {prepareMvp}=await import('./step05-mvp.mjs');
  const projection=await prepareMvp(input.target);
  // Use only the reviewed, locally projected policy module. No source or
  // module URL is supplied by the owner packet.
  const source=projection.sources['scripts/c2-h2-lifecycle-signing-status-contract.mjs'];
  const {createC2H2MultiSignLifecyclePolicy}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
  const policyFor=proposal=>createC2H2MultiSignLifecyclePolicy({enabled:true,proposal,
   mode:'bounded-per-request-multisign-v1',maxSignAttempts:6});
  input.policy=policyFor(input.proposal);
  const result=await signedRehearsal(input,{policyFor,
   sign:async(role,bytes)=>Buffer.from(await ask(role,bytes.toString('base64')),'base64'),
   attachAndObserve:(raw,trust)=>ask('attach',{config:raw.toString('base64'),trust}),
   publishAndObserve:value=>ask('publish',value)});
  process.stdout.write(JSON.stringify({step:'complete',value:result})+'\n');
 }finally{lines.close();}
}
