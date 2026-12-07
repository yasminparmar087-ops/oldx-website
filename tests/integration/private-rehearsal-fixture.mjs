import {generateKeyPairSync,sign} from 'node:crypto';
import {ROLES,canonical,sha,candidateOrigins,createRehearsalDeclaration,verifyRehearsalAdmission,
 activateRehearsalDeclaration} from '../../functions/staging-marketplace/four-role/contract.mjs';
import {C2_H2_LIFECYCLE_REVIEW_SCOPE as scope,createC2H2MultiSignLifecyclePolicy}
 from '../../scripts/c2-h2-lifecycle-signing-status-contract.mjs';

const keys=Array.from({length:3},()=>generateKeyPairSync('rsa',{modulusLength:2048}));
const pin=i=>sha(keys[i].publicKey.export({type:'spki',format:'der'}));
const pem=i=>keys[i].publicKey.export({type:'spki',format:'pem'});
const purpose='oldx.h2ah.private-rehearsal.';
function envelope(value,i){
 const raw=Buffer.from(canonical(value));
 return {payload:raw.toString('base64url'),signature:sign('RSA-SHA256',raw,keys[i].privateKey).toString('base64url')};
}
const encoded=(value,i)=>Buffer.from(JSON.stringify(envelope(value,i))).toString('base64url');

export function rehearsalFixture(runId='offline',initial=1800000000000){
 let t=initial;
 const now=()=>t,startsAtMs=t-1000,expiresAtMs=t+60000;
 const actors={seller:'synthetic-c2-'+runId+'-seller',buyer:'synthetic-c2-'+runId+'-buyer'};
 const proposal={v:1,purpose:scope.purpose,projectId:scope.projectId,databaseId:scope.databaseId,runId,
  gatewayEmail:scope.gatewayEmail,gatewayUid:scope.gatewayUid,keyVersion:scope.keyVersion,
  keyPublicSpkiSha256:scope.keyPublicSpkiSha256,mode:'one-server-held-kms-grant',signAttempts:1,
  startsAtMs,expiresAtMs,actors,approvalSha256:sha('approval'),runNonceSha256:sha('nonce'),
  phaseNonceSha256:Object.fromEntries(scope.phases.map(p=>[p,sha(p)])),phases:scope.phases,
  limits:{maxRequests:20,maxActors:2,maxProducts:1,maxPhotos:1},grantServerOnly:true,
  legacyOneSignTombstoneImmutable:true,durableStageLedgerRequired:true};
 const policy=createC2H2MultiSignLifecyclePolicy({enabled:true,proposal,mode:'bounded-per-request-multisign-v1',maxSignAttempts:6});
 const mounts=['config','trust','cursor'].reduce((out,name)=>({...out,[name]:'projects/oldx-staging/secrets/'+name+'/versions/1'}),{});
 const roles=Object.fromEntries(Object.entries(ROLES).map(([role,r],i)=>[role,{...candidateOrigins(role)[0],
  principal:r.principal,uid:r.uid,serviceUid:'00000000-0000-0000-0000-'+String(i+1).padStart(12,'0'),
  revision:r.imageName+(role==='reader'?'-h2ah':'')+'-candidate',
  image:'asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'+r.imageName+'@sha256:'+sha(role),
  attachments:{config:mounts.config,trust:mounts.trust,...role==='backend'?{cursor:mounts.cursor}:{}}}]));
 const configuration={v:1,purpose:purpose+'declaration.v1',projectId:'oldx-staging',databaseId:'(default)',
  sourceRevision:'9'.repeat(40),policyDigest:sha(JSON.stringify(policy)),releaseDigest:sha('release'),
  lifecycleApprovalKeySha256:pin(2),startsAtMs,expiresAtMs,network:{ingress:'internal',vpcEgress:'all-traffic',
   privateGoogleAccess:true,vpc:'projects/oldx-staging/global/networks/staging',subnet:'projects/oldx-staging/regions/asia-south1/subnetworks/staging'},
  roles,activation:{bucket:'oldx-staging-step05-v2-38472235077',object:'step05/activation/'+'a'.repeat(32)+'.json',spkiSha256:pin(1)},
  clientPrincipal:'oldx-step05-v2-client@oldx-staging.iam.gserviceaccount.com',clientUid:'111111111111111111111',runId,
  media:{provider:'firebase-storage',bucket:'oldx-staging-step05-fixtures-38472235077',object:'step05/v2/synthetic/'+'b'.repeat(32)+'.webp',
   generation:'33',sha256:'22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c',
   derivativeId:'image_'+'c'.repeat(20),version:1,contentType:'image/webp'}};
 const declarationOptions={enabled:true,configuration,envelope:envelope(configuration,0),
  controllerPublicKeyPem:pem(0),controllerSpkiSha256:pin(0),now};
 const declaration=createRehearsalDeclaration(declarationOptions);
 const observation={v:1,purpose:purpose+'observation.v1',declarationSha256:declaration.digest,
  observedAtMs:startsAtMs,startsAtMs,expiresAtMs,roles:Object.fromEntries(Object.entries(roles).map(([role,facts])=>[role,{
   serviceUid:facts.serviceUid,revision:facts.revision,factsSha256:sha(canonical(facts)),readbackSha256:sha(role+'receipt'),
   ingress:'internal',invokerIamDisabled:false,oldPercent:100,candidatePercent:0,oldRevision:facts.revision.replace('candidate','old')}]))};
 const activation={claim:observation,envelope:envelope(observation,1),publicKeyPem:pem(1)};
 const bytes=Buffer.from(JSON.stringify(activation));
 const lifecycle={v:1,purpose:purpose+'lifecycle.v1',declarationSha256:declaration.digest,observationSha256:sha(canonical(observation)),
  activation:{bucket:configuration.activation.bucket,object:configuration.activation.object,generation:'18446744073709551615',sha256:sha(bytes)},
  policyDigest:configuration.policyDigest,releaseDigest:configuration.releaseDigest,runId,sellerUid:actors.seller,buyerUid:actors.buyer,
  mediaSha256:configuration.media.sha256,maxProducts:1,maxPhotos:1,maxSignAttempts:6,maxStatusReads:24,maxRequests:20,startsAtMs,expiresAtMs};
 const proof=encoded(lifecycle,2);
 const admission=verifyRehearsalAdmission(declaration,proof,pem(2),now);
 const authority=activateRehearsalDeclaration(declaration,{admission,activation,bytes,now});
 const stop=encoded({v:1,purpose:purpose+'stop.v1',declarationSha256:declaration.digest,lifecycleSha256:admission.digest,
  activationGeneration:lifecycle.activation.generation,runId,expiresAtMs},2);
 return {now,setTime:value=>{t=value;},expiresAtMs,configuration,declarationOptions,declaration,admission,activation,bytes,
  authority,proof,stop,lifecycle,lifecyclePem:pem(2),signLifecycle:claim=>encoded(claim,2),policy,proposal,actors};
}
