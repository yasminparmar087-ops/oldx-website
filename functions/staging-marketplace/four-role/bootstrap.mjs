import {verifyRehearsalClient} from './protocol.mjs';
import {readFile} from 'node:fs/promises';
import {activateFourRoleDeclaration,candidateRoute,createFourRoleDeclaration,requireFourRoleAuthority,ROLES,sha,createRehearsalDeclaration,verifyRehearsalAdmission,activateRehearsalDeclaration} from './contract.mjs';
import {createFourRoleRuntime} from './bindings.mjs';
import {readOwnMetadataOAuth} from './metadata-oauth.mjs';
import {readBytes} from './protocol.mjs';
import {c2LifecycleBoundary} from '../../../scripts/c2-h2-lifecycle-boundary.mjs';
import {parseBoundedJson} from '../../../scripts/bounded-json.mjs';
import {H2S_VERSION_URL,H2S_PUBLIC_URL} from '../../../scripts/c2-h2-independent-kms-version-status.mjs';
const off=()=>({ready:false,fetch:async()=>new Response(null,{status:503}),close:async()=>{}});
const fixed='/run/oldx/';
export function privateRehearsalEnabled(env){
 return env.OLDX_H2AH_PRIVATE_REHEARSAL==='true'&&env.OLDX_H2AH_ENABLED==='true'&&
  env.OLDX_FIREBASE_PROJECT_ID==='oldx-staging'&&env.OLDX_FIREBASE_ENV==='staging'&&
  ![env.VERCEL_ENV==='production',
   env.OLDX_DEPLOYMENT_ENV==='production',env.OLDX_BACKEND_ENV==='production',
   ...['GOOGLE_CLOUD_PROJECT','GCLOUD_PROJECT'].map(k=>env[k]&&env[k]!=='oldx-staging')].some(Boolean);
}
export async function bootstrapFourRole(role,{env=process.env,read=readFile,transport=globalThis.fetch,now=Date.now,
 rehearsalProof,clientAssertion}={}){
 if(env.OLDX_H2AH_ENABLED!=='true')return off();
 const rehearsal=privateRehearsalEnabled(env);
 if(!rehearsal&&(env.OLDX_H2AH_PRIVATE_REHEARSAL!==undefined&&env.OLDX_H2AH_PRIVATE_REHEARSAL!=='false'||
  rehearsalProof!=null||clientAssertion!=null))return off();
 try{
 if(!ROLES[role]||['GOOGLE_APPLICATION_CREDENTIALS','CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE',
 'FIRESTORE_EMULATOR_HOST','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST',
 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'].some(k=>env[k])||
 env.GCE_METADATA_HOST&&env.GCE_METADATA_HOST!=='metadata.google.internal'||
 env.GCE_METADATA_ROOT||env.GCE_METADATA_IP)throw Error('UNTRUSTED_ENV');
 const [raw,pin,provenanceRaw]=await Promise.all([
 read(fixed+'config/runtime.json','utf8'),read(fixed+'trust/controller-spki.sha256','utf8'),
 read(new URL('../../../deployment/four-role/source-provenance.json',import.meta.url),'utf8')]);
 if(raw.length>131072||pin.length>80||provenanceRaw.length>65536)throw Error('SIZE');
 const config=JSON.parse(raw),provenance=JSON.parse(provenanceRaw);
 const declaration=(rehearsal?createRehearsalDeclaration:createFourRoleDeclaration)({enabled:true,configuration:config.configuration,envelope:config.envelope,
 controllerPublicKeyPem:config.controllerPublicKeyPem,controllerSpkiSha256:pin.trim(),now});
 if(declaration?.configuration.v!==(rehearsal?1:2)||provenance.sourceRevision!==declaration.configuration.sourceRevision||
 provenance.role!==role||env.K_REVISION!==declaration.configuration.roles[role].revision)throw Error('PROVENANCE');
 const files=provenance.files;
 if(!files||Object.keys(files).length<10||!files['functions/staging-marketplace/four-role/'+role+'.mjs'])
 throw Error('SOURCE_MANIFEST');
 for(const [path,digest]of Object.entries(files)){
 if(!/^(?:(?:functions|features|scripts)\/[A-Za-z0-9_./-]+\.mjs|package(?:-lock)?\.json)$/.test(path)||
 path.includes('..')||!/^[a-f0-9]{64}$/.test(digest)||
 sha(await read(new URL('../../../'+path,import.meta.url)))!==digest)throw Error('SOURCE_HASH');
 }
 const admission=rehearsal?verifyRehearsalAdmission(declaration,rehearsalProof,config.lifecycleApproval?.publicKeyPem,now):null;
 if(rehearsal&&!admission)throw Error('REHEARSAL_ADMISSION');
 const fetchGoogleKeys=(url,init)=>{
 if(url!=='https://www.googleapis.com/oauth2/v3/certs'||init?.method!=='GET')throw Error('JWKS_SCOPE');
 return transport(url,{...init,redirect:'error',credentials:'omit'});
 };
 if(rehearsal&&role==='mediator'&&!await verifyRehearsalClient(declaration.configuration,clientAssertion,fetchGoogleKeys,now))
  throw Error('REHEARSAL_CLIENT');
 const metadataBase='http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/';
 const fetchMetadata=(url,init)=>{
 const u=new URL(url);
 if(!url.startsWith(metadataBase)||!['email','token','identity'].includes(u.pathname.split('/').at(-1))||
 init?.method!=='GET')throw Error('METADATA_SCOPE');
 return transport(url,{...init,redirect:'error',credentials:'omit'});
 };
 // The independent observer publishes after metadata readback. This object is
 // outside the Secret Manager attachment set and can never provide runtime config.
 const observed=await c2LifecycleBoundary(async signal=>{
 const {bucket,object}=declaration.configuration.activation;
 const generation=admission?.claim.activation.generation;
 const url=`https://storage.googleapis.com/storage/v1/b/${bucket}/o/${encodeURIComponent(object)}?alt=media`+
  (rehearsal?`&generation=${generation}&ifGenerationMatch=${generation}`:'');
 const token=await readOwnMetadataOAuth(role,fetchMetadata,signal);
 const response=await transport(url,{method:'GET',headers:{authorization:'Bearer '+token.access_token},
 redirect:'error',credentials:'omit',cache:'no-store',signal});
 if(!(response instanceof Response)||response.status!==200||response.redirected||
 response.url&&response.url!==url)throw Error('ACTIVATION_READ');
 const bytes=await readBytes(response,32768);
 const parsed=parseBoundedJson(bytes,{maxBytes:32768});
 if(!parsed.ok)throw Error('ACTIVATION_DATA');
 return {activation:parsed.value,bytes};
 },{timeoutMs:3000});
 const authority=(rehearsal?activateRehearsalDeclaration:activateFourRoleDeclaration)(declaration,{...observed,admission,now});
 requireFourRoleAuthority(authority,{rehearsal});
 const facts=authority.configuration.roles;
 const fetchPrivate=(url,init)=>{
 requireFourRoleAuthority(authority,{rehearsal});
 if(!Object.values(facts).some(r=>candidateRoute(r)===new URL(url).origin)||init?.method!=='POST')throw Error('PRIVATE_SCOPE');
 return transport(url,{...init,redirect:'error',credentials:'omit'});
 };
 const fetchKms=(url,init)=>{
 requireFourRoleAuthority(authority,{rehearsal});
 const allowed=role==='reader'&&init?.method==='GET'&&[H2S_VERSION_URL,H2S_PUBLIC_URL].includes(url)||
 role==='gateway'&&init?.method==='POST'&&url===H2S_VERSION_URL+':asymmetricSign';
 if(!allowed)throw Error('KMS_ROLE_SCOPE');return transport(url,{...init,redirect:'error',credentials:'omit'});
 };
 const cursorKey=role==='backend'?new Uint8Array(await read(fixed+'cursor/cursor-key')):undefined;
 return await createFourRoleRuntime({enabled:true,role,authority,configuration:config,
 fetchMetadata,fetchGoogleKeys,fetchPrivate,fetchKms,cursorKey,now,rehearsal,
 verifyClient:(token,signal)=>verifyRehearsalClient(declaration.configuration,token,fetchGoogleKeys,now,signal)});
 }catch{return off();} // No secret/error/body/config logging; absent real proof stays OFF.
}
