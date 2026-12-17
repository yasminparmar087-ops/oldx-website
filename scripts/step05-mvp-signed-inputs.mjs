// Offline input construction only. No signing, private keys, provider calls,
// authority, dispatch or renewal of the historical execution window.
import {canonical,sha} from '../functions/staging-marketplace/four-role/contract.mjs';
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
   f.image.startsWith('asia-south1-docker.pkg.dev/'+P+'/'+P+'-images/'+imageName+'@sha256:')&&
   hex(f.image.slice(-64))&&f.image.split('@sha256:').length===2&&exact(f.attachments,mounts)&&
   mounts.every(k=>[P,N].some(p=>f.attachments[k].startsWith('projects/'+p+'/secrets/oldx-step05-v2-'+k+'/versions/'))&&
    gen(f.attachments[k].split('/versions/')[1])),'ROLE_FACTS');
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
