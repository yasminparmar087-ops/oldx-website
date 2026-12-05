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
const freeze=x=>{if(x&&typeof x==='object'){Object.values(x).forEach(freeze);Object.freeze(x);}return x;};
export const runOrigin=x=>{try{const u=new URL(x);return u.origin===x&&u.protocol==='https:'&&
 /^[-a-z0-9]+\.[-a-z0-9]+\.run\.app$/.test(u.hostname)&&!u.username&&!u.password&&!u.port;}catch{return false;}};
const old=new Set(['49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec',
 'dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54',
 '6abfcb367ebc291572c774c1592a986be2ab26a2486f73093401327495a5962a','576a1faa599459ed9b1cdeccc01a3adc2076dffff617bec42f38df7d3a75663e',
 '612f3c02806a93d991127f87e34391646edf9bad251bb22b8aace90a434bc30a',
 '4b1bd8a5cba33e96969f8f92ebd73b73f281b6ca5279fd2b14d3be8e9a5391f2']);
const authorities=new WeakSet(),declarations=new WeakSet();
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
export function createFourRoleDeclaration({enabled=false,configuration,envelope,
 controllerPublicKeyPem,controllerSpkiSha256,now=Date.now}={}){
 if(enabled!==true)return null;
 try{
 const c=JSON.parse(canonical(configuration)),clock=now(),candidate=c.v===2;
 if((candidate?c.purpose!=='oldx.h2ah.candidate-declaration.v2':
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
 declarations.add(result);
 return result;
 }catch{return null;}
}

export function activateFourRoleDeclaration(declaration,{activation,now=Date.now}={}){
 if(!declarations.has(declaration))return null;
 try{
 const c=declaration.configuration,isCandidate=c.v===2,clock=now();
 let starts=c.startsAtMs,expires=c.expiresAtMs,digest=declaration.digest;
 if(isCandidate){
 const claim=JSON.parse(canonical(activation.claim));
 if(claim.v!==1||claim.purpose!=='oldx.h2ah.observed-attachments.v1'||
 claim.declarationSha256!==digest||!Number.isSafeInteger(claim.observedAtMs)||
 !Number.isSafeInteger(claim.startsAtMs)||claim.observedAtMs<starts||
 claim.observedAtMs>claim.startsAtMs||claim.startsAtMs-claim.observedAtMs>300000||
 !Number.isSafeInteger(claim.expiresAtMs)||claim.startsAtMs<starts||claim.expiresAtMs>expires||
 claim.expiresAtMs-claim.startsAtMs>1200000||!data(claim.roles)||
 Object.keys(claim.roles).sort().join(',')!==roleNames)return null;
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
 }
 if(!Number.isSafeInteger(clock)||clock<starts||clock>=expires)return null;
 const value=Object.freeze({configuration:c,digest,controllerSpkiSha256:declaration.controllerSpkiSha256,startsAtMs:starts,expiresAtMs:expires,
 fresh(){const t=now();return Number.isSafeInteger(t)&&t>=starts&&t<expires;}});
 authorities.add(value);
 return value;
 }catch{return null;}
}

export function createFourRoleAuthority(options={}){
 return activateFourRoleDeclaration(createFourRoleDeclaration(options),options);
}
export function requireFourRoleAuthority(value){
 if(!authorities.has(value)||!value.fresh())throw Error('H2AH_RUNTIME_AUTHORITY_UNAVAILABLE');return value;
}
