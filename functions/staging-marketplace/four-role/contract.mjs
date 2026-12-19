import {createHash,createPublicKey,verify,constants} from 'node:crypto';
export const ROLES=Object.freeze({
 mediator:Object.freeze({principal:'oldx-c2-web-mediator@oldx-staging.iam.gserviceaccount.com',uid:'100779414920484819274',imageName:'oldx-c2-mediator-h2ah'}),
 gateway:Object.freeze({principal:'oldx-c2-private-gateway@oldx-staging.iam.gserviceaccount.com',uid:'107238619872767759560',imageName:'oldx-c2-gateway-h2ah'}),
 backend:Object.freeze({principal:'oldx-c2-product-backend@oldx-staging.iam.gserviceaccount.com',uid:'106984791114720194680',imageName:'oldx-c2-backend-h2ah'}),
 reader:Object.freeze({principal:'oldx-c2-kms-reader@oldx-staging.iam.gserviceaccount.com',uid:'107336955065718475994',imageName:'oldx-c2-kms-reader'}),
});
export const sha=value=>createHash('sha256').update(value).digest('hex');
export const data=x=>x!==null&&typeof x==='object'&&Object.getPrototypeOf(x)===Object.prototype&&
 Reflect.ownKeys(x).every(k=>typeof k==='string'&&Object.hasOwn(Object.getOwnPropertyDescriptor(x,k),'value'));
export function canonical(x){
 if(x===null||typeof x==='string'||typeof x==='boolean'||Number.isSafeInteger(x))return JSON.stringify(x);
 if(Array.isArray(x))return '['+x.map(canonical).join(',')+']';
 if(!data(x))throw Error('H2AH_INVALID_RECORD');
 return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
}
// The signed release already commits to an identity evidence digest. Include
// the retained evidence and the exact per-role sources in that commitment.
// The shared declaration remains readable by the two unmodified images.
export function routeRepairIdentity(base,repair,identity){
 if(![base,repair].every(x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x))||base===repair||
    typeof identity!=='string'||!/^(?!0{64}$)[a-f0-9]{64}$/.test(identity))throw Error('REPAIR_IDENTITY');
 return sha(canonical({purpose:'oldx.step05.route-repair.v1',identity,
  sources:{reader:base,backend:base,gateway:repair,mediator:repair}}));
}
export function sourceMatches(provenance,role,declaration,config,rehearsal){
 if(provenance.role!==role)return false;
 const c=declaration.configuration;
 if(!Object.hasOwn(provenance,'routeBaseRevision'))return provenance.sourceRevision===c.sourceRevision;
 if(!rehearsal||!['mediator','gateway'].includes(role)||provenance.routeBaseRevision!==c.sourceRevision)return false;
 const release=config.releaseContract;
 return sha(JSON.stringify(release))===c.releaseDigest&&release.images[role]===c.roles[role].image&&
  release.evidence.identity===routeRepairIdentity(c.sourceRevision,provenance.sourceRevision,config.identityEvidence);
}
const freeze=x=>{if(x&&typeof x==='object'){Object.values(x).forEach(freeze);Object.freeze(x);}return x;};
export const runOrigin=x=>{try{const u=new URL(x);return u.origin===x&&u.protocol==='https:'&&
 /^[-a-z0-9]+\.[-a-z0-9]+\.run\.app$/.test(u.hostname)&&!u.username&&!u.password&&!u.port;}catch{return false;}};
const old=new Set(['49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec',
 'dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54',
 '6abfcb367ebc291572c774c1592a986be2ab26a2486f73093401327495a5962a','576a1faa599459ed9b1cdeccc01a3adc2076dffff617bec42f38df7d3a75663e',
 '612f3c02806a93d991127f87e34391646edf9bad251bb22b8aace90a434bc30a',
 '4b1bd8a5cba33e96969f8f92ebd73b73f281b6ca5279fd2b14d3be8e9a5391f2']);
const authorities=new WeakSet(),declarations=new WeakSet(),rehearsals=new WeakSet();
const rehearsalDomain='oldx.h2ah.private-rehearsal.';
const exact=(value,keys)=>data(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const generation=value=>typeof value==='string'&&/^[1-9][0-9]{0,19}$/.test(value);
const requestPin='69a50043b9979b8b695ca4dc426bcb58d14666b0dc2da27ce823f57f53d46aba';
export const REHEARSAL_PROOF='x-oldx-rehearsal-proof';
export const REHEARSAL_CLIENT='x-oldx-rehearsal-client';
export const REHEARSAL_STOP='/internal/rehearsal-stop';
const hex=/^[a-f0-9]{64}$/;
const roleNames=Object.keys(ROLES).sort().join(',');
const candidateTag='oldx-step05-pilot';
const approvalObject=/^step05\/activation\/[a-f0-9]{32}\.json$/;
export const candidateRoute=facts=>facts.routeOrigin??facts.origin;
const serviceName=role=>role==='reader'?'oldx-c2-kms-reader-h2ah':ROLES[role].imageName;
export function candidateOrigins(role){
 if(!Object.hasOwn(ROLES,role))return [];
 const name=serviceName(role);
 const canonicalRoot=`https://${name}-lqpaz3pd5a-el.a.run.app`;
 const deterministicRoot=`https://${name}-38472235077.asia-south1.run.app`;
 return [canonicalRoot,deterministicRoot].map(root=>({origin:root,
 routeOrigin:`https://${candidateTag}---${root.slice(8)}`}));
}
function candidateFacts(role,r){
 const name=serviceName(role),roots=candidateOrigins(role);
 const mounts=role==='backend'?['config','cursor','trust']:['config','trust'];
 return roots.some(root=>r.origin===root.origin)&&roots.some(root=>r.routeOrigin===root.routeOrigin)&&
 /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(r.serviceUid)&&
 r.revision.startsWith(name+'-')&&data(r.attachments)&&Object.keys(r.attachments).sort().join(',')===mounts.join(',')&&
 mounts.every(mount=>{
  const version=r.attachments[mount];
  return typeof version==='string'&&/^projects\/(?:38472235077|oldx-staging)\/secrets\/[A-Za-z0-9_-]{1,255}\/versions\/[1-9][0-9]{0,18}$/.test(version);
 });
}
function verifyEnvelope(value,envelope,pem,pin){
 if(typeof pem!=='string'||pem.length>8192||!pem.startsWith('-----BEGIN PUBLIC KEY-----\n'))return null;
 const key=createPublicKey(pem),bits=key.asymmetricKeyDetails?.modulusLength;
 if(key.asymmetricKeyType!=='rsa'||bits<2048||bits>4096||key.asymmetricKeyDetails?.publicExponent!==65537n||
 sha(key.export({type:'spki',format:'der'}))!==pin)return null;
 const bytes=Buffer.from(canonical(value)),signature=Buffer.from(envelope?.signature??'','base64url');
 return envelope?.payload===bytes.toString('base64url')&&signature.length===bits/8&&
 signature.toString('base64url')===envelope.signature&&
 verify('RSA-SHA256',bytes,{key,padding:constants.RSA_PKCS1_PADDING},signature)?sha(bytes):null;
}
// Controller declaration pins immutable attachments. It does not attest that they exist.
function declarationFor({enabled=false,configuration,envelope,
 controllerPublicKeyPem,controllerSpkiSha256,now=Date.now}={},rehearsal=false){
 if(enabled!==true)return null;
 try{
 const c=JSON.parse(canonical(configuration)),clock=now(),candidate=rehearsal||c.v===2;
 if((rehearsal?c.v!==1||c.purpose!==rehearsalDomain+'declaration.v1':candidate?c.purpose!=='oldx.h2ah.candidate-declaration.v2':
 c.v!==1||c.purpose!=='oldx.h2ah.four-private-hosts.v1')||c.projectId!=='oldx-staging'||
 c.databaseId!=='(default)'||!/^[a-f0-9]{40}$/.test(c.sourceRevision)||
 !hex.test(c.policyDigest)||!hex.test(c.releaseDigest)||
 !hex.test(c.lifecycleApprovalKeySha256)||!Number.isSafeInteger(clock)||
 !Number.isSafeInteger(c.startsAtMs)||!Number.isSafeInteger(c.expiresAtMs)||
 c.startsAtMs>clock||c.expiresAtMs<=clock||c.expiresAtMs-c.startsAtMs>(candidate?86400000:1200000)||
 c.network?.ingress!=='internal'||c.network.vpcEgress!=='all-traffic'||
 c.network.privateGoogleAccess!==true||
 !/^projects\/oldx-staging\/global\/networks\/[a-z][a-z0-9-]{0,62}$/.test(c.network.vpc)||
 !/^projects\/oldx-staging\/regions\/asia-south1\/subnetworks\/[a-z][a-z0-9-]{0,62}$/.test(c.network.subnet)||
 !data(c.roles)||Object.keys(c.roles).sort().join(',')!==roleNames)return null;
 if(rehearsal&&(!exact(c,['v','purpose','projectId','databaseId','sourceRevision','policyDigest','releaseDigest',
  'lifecycleApprovalKeySha256','startsAtMs','expiresAtMs','network','roles','activation','clientPrincipal','clientUid','runId','media'])||
  c.clientPrincipal!=='oldx-step05-v2-client@oldx-staging.iam.gserviceaccount.com'||
  !/^[0-9]{21}$/.test(c.clientUid)||Object.values(ROLES).some(r=>r.uid===c.clientUid)||
  !/^[A-Za-z0-9_-]{1,30}$/.test(c.runId)||
  !exact(c.activation,['bucket','object','spkiSha256'])||
  c.activation.bucket!=='oldx-staging-step05-v2-38472235077'||
  !exact(c.media,['provider','bucket','object','generation','sha256','derivativeId','version','contentType'])||
  c.media.provider!=='firebase-storage'||c.media.bucket!=='oldx-staging-step05-fixtures-38472235077'||
  !/^step05\/v2\/synthetic\/[a-f0-9]{32}\.webp$/.test(c.media.object)||
  !generation(c.media.generation)||c.media.sha256!=='22c3689729df208a89f4f7a2a845a8529578b3aba4f4ebda1bc3c9b95088e67c'||
  !/^image_[A-Za-z0-9_-]{20,80}$/.test(c.media.derivativeId)||c.media.version!==1||
  c.media.contentType!=='image/webp'||[controllerSpkiSha256,c.activation.spkiSha256,c.lifecycleApprovalKeySha256].includes(requestPin)))return null;
 if(candidate&&(!data(c.activation)||!hex.test(c.activation.spkiSha256)||
 new Set([c.activation.spkiSha256,controllerSpkiSha256,c.lifecycleApprovalKeySha256]).size!==3||
 typeof c.activation.bucket!=='string'||!/^oldx-staging-[a-z0-9-]{3,48}$/.test(c.activation.bucket)||
 !approvalObject.test(c.activation.object)))return null;
 for(const [role,pin]of Object.entries(ROLES)){
 const r=c.roles[role],prefix='asia-south1-docker.pkg.dev/oldx-staging/oldx-staging-images/'+pin.imageName+'@sha256:';
 if(!data(r)||r.principal!==pin.principal||r.uid!==pin.uid||!runOrigin(r.origin)||
 typeof r.image!=='string'||!r.image.startsWith(prefix)||!hex.test(r.image.slice(prefix.length))||
 old.has(r.image.slice(-64))||!/^[a-z0-9][a-z0-9-]{0,80}$/.test(r.revision)||
 (candidate?(!candidateFacts(role,r)||Object.hasOwn(r,'attachmentEvidenceSha256')):
 (!hex.test(r.attachmentEvidenceSha256)||Object.hasOwn(r,'routeOrigin'))))return null;
 }
 if(new Set(Object.values(c.roles).map(r=>r.image.slice(-64))).size!==4||
 new Set(Object.values(c.roles).map(r=>r.origin)).size!==4||
 (candidate&&(new Set(Object.values(c.roles).map(r=>r.serviceUid)).size!==4||
 !Object.values(c.roles).every(r=>r.attachments.config===c.roles.backend.attachments.config&&
 r.attachments.trust===c.roles.backend.attachments.trust)||
 new Set(Object.values(c.roles.backend.attachments).map(value=>value.split('/versions/')[0])).size!==3)))return null;
 const digest=verifyEnvelope(c,envelope,controllerPublicKeyPem,controllerSpkiSha256);
 if(!digest)return null;
 const result=Object.freeze({configuration:freeze(c),digest,controllerSpkiSha256});
 (rehearsal?rehearsals:declarations).add(result);
 return result;
 }catch{return null;}
}

export const createFourRoleDeclaration=options=>declarationFor(options);
export const createRehearsalDeclaration=options=>declarationFor(options,true);

function activate(declaration,{activation,admission,bytes,now=Date.now}={},rehearsal=false){
 if(!(rehearsal?rehearsals:declarations).has(declaration))return null;
 try{
 const c=declaration.configuration,isCandidate=rehearsal||c.v===2,clock=now();
 let starts=c.startsAtMs,expires=c.expiresAtMs,digest=declaration.digest,observation;
 if(isCandidate){
 const claim=JSON.parse(canonical(activation.claim));
 if(claim.v!==1||claim.purpose!==(rehearsal?rehearsalDomain+'observation.v1':'oldx.h2ah.observed-attachments.v1')||
 claim.declarationSha256!==digest||!Number.isSafeInteger(claim.observedAtMs)||
 !Number.isSafeInteger(claim.startsAtMs)||claim.observedAtMs<starts||
 claim.observedAtMs>claim.startsAtMs||claim.startsAtMs-claim.observedAtMs>300000||
 !Number.isSafeInteger(claim.expiresAtMs)||claim.startsAtMs<starts||claim.expiresAtMs>expires||
 claim.expiresAtMs-claim.startsAtMs>1200000||!data(claim.roles)||
 Object.keys(claim.roles).sort().join(',')!==roleNames)return null;
 if(rehearsal&&!exact(claim,['v','purpose','declarationSha256','observedAtMs','startsAtMs','expiresAtMs','roles']))return null;
 for(const [role,facts]of Object.entries(c.roles)){
 const observed=claim.roles[role];
 if(!data(observed)||observed.serviceUid!==facts.serviceUid||observed.revision!==facts.revision||
 observed.factsSha256!==sha(canonical(facts))||!hex.test(observed.readbackSha256)||
 observed.ingress!=='internal'||observed.invokerIamDisabled!==false||
 observed.oldPercent!==100||observed.candidatePercent!==0||
 typeof observed.oldRevision!=='string'||observed.oldRevision===facts.revision||
 !observed.oldRevision.startsWith(serviceName(role)+'-')||
 !/^[a-z0-9-]{1,63}$/.test(observed.oldRevision))return null;
 }
 const activationDigest=verifyEnvelope(claim,activation.envelope,activation.publicKeyPem,c.activation.spkiSha256);
 if(!activationDigest)return null;
 digest=sha(canonical({declaration:digest,activation:activationDigest}));
 starts=claim.startsAtMs;expires=claim.expiresAtMs;
 if(rehearsal){
  observation=freeze(claim);
  if(!rehearsalAdmissions.has(admission)||admission.declaration!==declaration||admission.claim.observationSha256!==activationDigest||
   !(bytes instanceof Uint8Array)||sha(bytes)!==admission.claim.activation.sha256||
   canonical(JSON.parse(Buffer.from(bytes).toString('utf8')))!==canonical(activation))return null;
  starts=Math.max(starts,admission.claim.startsAtMs);
  expires=Math.min(expires,admission.claim.expiresAtMs);
  digest=sha(canonical({mode:'rehearsal',declaration:digest,lifecycle:admission.digest}));
 }
 }
 if(!Number.isSafeInteger(clock)||clock<starts||clock>=expires)return null;
 const value=Object.freeze({configuration:c,digest,controllerSpkiSha256:declaration.controllerSpkiSha256,startsAtMs:starts,expiresAtMs:expires,
 ...(rehearsal?{rehearsal:admission,observation}:{}),
 fresh(){const t=now();return Number.isSafeInteger(t)&&t>=starts&&t<expires;}});
 (rehearsal?rehearsals:authorities).add(value);
 return value;
 }catch{return null;}
}

export const activateFourRoleDeclaration=(declaration,options)=>activate(declaration,options);
export const activateRehearsalDeclaration=(declaration,options)=>activate(declaration,options,true);

function signedClaim(encoded,pem,pin){
 if(typeof encoded!=='string'||encoded.length>5500)return null;
 try{
  const raw=Buffer.from(encoded,'base64url');
  if(raw.toString('base64url')!==encoded)return null;
  const envelope=JSON.parse(raw.toString('utf8'));
  if(!exact(envelope,['payload','signature']))return null;
  const claim=JSON.parse(Buffer.from(envelope.payload,'base64url').toString('utf8'));
  const digest=verifyEnvelope(claim,envelope,pem,pin);
  return digest?{claim,digest}:null;
 }catch{return null;}
}
export function verifyRehearsalAdmission(declaration,encoded,pem,now=Date.now){
 if(!rehearsals.has(declaration)||!Object.hasOwn(declaration,'controllerSpkiSha256')||
  Object.hasOwn(declaration,'fresh'))return null;
 const c=declaration.configuration,proof=signedClaim(encoded,pem,c.lifecycleApprovalKeySha256),p=proof?.claim,
  a=p?.activation,t=now();
 if(!exact(p,['v','purpose','declarationSha256','observationSha256','activation','policyDigest','releaseDigest',
  'runId','sellerUid','buyerUid','mediaSha256','maxProducts','maxPhotos','maxSignAttempts','maxStatusReads',
  'maxRequests','startsAtMs','expiresAtMs'])||
  p.v!==1||p.purpose!==rehearsalDomain+'lifecycle.v1'||p.declarationSha256!==declaration.digest||
  !hex.test(p.observationSha256)||!exact(a,['bucket','object','generation','sha256'])||
  a.bucket!==c.activation.bucket||a.object!==c.activation.object||!generation(a.generation)||!hex.test(a.sha256)||
  p.policyDigest!==c.policyDigest||p.releaseDigest!==c.releaseDigest||p.runId!==c.runId||
  p.sellerUid!=='synthetic-c2-'+c.runId+'-seller'||p.buyerUid!=='synthetic-c2-'+c.runId+'-buyer'||
  p.mediaSha256!==c.media.sha256||p.maxProducts!==1||p.maxPhotos!==1||p.maxSignAttempts!==6||
  p.maxStatusReads!==24||p.maxRequests!==20||
  ![t,p.startsAtMs,p.expiresAtMs].every(Number.isSafeInteger)||p.startsAtMs<c.startsAtMs||
  p.expiresAtMs>c.expiresAtMs||p.startsAtMs>t||p.expiresAtMs<=t||
  p.expiresAtMs-p.startsAtMs>1200000)return null;
 const admission=Object.freeze({declaration,claim:freeze(p),digest:proof.digest,encoded,pem});
 rehearsalAdmissions.add(admission);return admission;
}
const rehearsalAdmissions=new WeakSet();
export function verifyRehearsalStop(authority,encoded){
 requireFourRoleAuthority(authority,{rehearsal:true});
 const a=authority.rehearsal,c=authority.configuration;
 const result=signedClaim(encoded,a.pem,c.lifecycleApprovalKeySha256);
 const p=result?.claim;
 return exact(p,['v','purpose','declarationSha256','lifecycleSha256','activationGeneration','runId','expiresAtMs'])&&
  p.v===1&&p.purpose===rehearsalDomain+'stop.v1'&&p.declarationSha256===a.declaration.digest&&
  p.lifecycleSha256===a.digest&&p.activationGeneration===a.claim.activation.generation&&
  p.runId===c.runId&&p.expiresAtMs===authority.expiresAtMs?result.digest:null;
}

export function createFourRoleAuthority(options={}){
 return activateFourRoleDeclaration(createFourRoleDeclaration(options),options);
}
export function requireFourRoleAuthority(value,{rehearsal=false}={}){
 if(!(rehearsal?rehearsals:authorities).has(value)||typeof value.fresh!=='function'||!value.fresh())throw Error('H2AH_RUNTIME_AUTHORITY_UNAVAILABLE');return value;
}


// Reconcile exact, independently retained readbacks. This performs no cleanup
// and never confers deletion authority on a caller or runtime service account.
export function verifyRehearsalCleanup(authority,evidence,{now=Date.now}={}){
 try{
 if(!rehearsals.has(authority)||!authority.rehearsal||!authority.observation)return false;
 const {rehearsal,configuration,observation,expiresAtMs}=authority,t=now(),r=evidence?.ledger;
 if(!exact(evidence,['ledger','activation','fixture','roles','product','settlementSha256'])||
    !Number.isSafeInteger(t)||!hex.test(evidence.settlementSha256??'')||r?.authoritySha256!==authority.digest||
    r?.windowEndMs!==expiresAtMs||!['STOPPED','COMPLETE'].includes(r?.state)||
    r.state==='STOPPED'&&(!hex.test(r.stopProofSha256??'')||
    !Number.isSafeInteger(r.stoppedAtMs)||r.stoppedAtMs>t||r.reservation&&(!r.responseSha256||r.stoppedOutcome==='UNKNOWN')&&t<expiresAtMs)||
    !exact(evidence.roles,Object.keys(ROLES)))return false;
 const removed=(row,target)=>exact(row,['bucket','object','generation','absent'])&&
  row.bucket===target.bucket&&row.object===target.object&&row.generation===target.generation&&row.absent===true;
 if(!removed(evidence.activation,rehearsal.claim.activation)||!removed(evidence.fixture,configuration.media)||
    !exact(evidence.product,['id','publicViewAbsent','privateRecordAbsent'])||
    evidence.product.id!=='c2_'+configuration.runId+'_product'||evidence.product.publicViewAbsent!==true||
    evidence.product.privateRecordAbsent!==true)return false;
 return Object.entries(evidence.roles).every(([role,row])=>
  exact(row,['serviceUid','candidateRevision','oldRevision','oldPercent','candidatePercent',
   'candidateTagAbsent','baselineIamSha256','finalIamSha256'])&&
  row.serviceUid===configuration.roles[role].serviceUid&&row.candidateRevision===configuration.roles[role].revision&&
  row.oldRevision===observation.roles[role].oldRevision&&row.oldPercent===100&&row.candidatePercent===0&&
  row.candidateTagAbsent===true&&hex.test(row.baselineIamSha256)&&row.baselineIamSha256===row.finalIamSha256);
 }catch{return false;}
}
