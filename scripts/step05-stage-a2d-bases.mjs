// No command runs at import. ONLY these two immutable public inputs may be acquired.
import {readFile,lstat} from 'node:fs/promises';
import {BASES,SCOPE as A2C_SCOPE,MARKER as A2C_MARKER,sha,claimOnce,validateBase} from './step05-stage-a2c-preflight.mjs';
import {must} from './step05-four-role-candidate-support.mjs';
import {strictJSONObject,validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
export const A2D_SCOPE='oldx.stage-a2d.pinned-bases.mediator-first.v1';
export const A2D_MARKER='/root/.oldx-step05-stage-a2d-once-20261130';
export const A2D_BASES=Object.freeze({
 runtime:Object.freeze({ref:'gcr.io/distroless/nodejs24-debian13@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec',source:'gcr.io/distroless/nodejs24-debian13:nonroot@sha256:49559f4ee6632a11a13a7e198183efee1226de7a8f437df83c180b01bd8253ec'}),
 builder:Object.freeze({ref:'docker.io/library/node@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54',source:'node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54'})
});
export function validateApprovedPins(bases=BASES){
 must(Object.keys(bases).length===2&&Object.entries(A2D_BASES).every(([key,v])=>bases[key]?.ref===v.source),'A2D_APPROVED_BASE_PINS_CHANGED');
 return A2D_BASES;
}
export async function verifyConsumedA2C(path=A2C_MARKER){
 const s=await lstat(path);must(s.isFile()&&!s.isSymbolicLink()&&s.uid===0&&!(s.mode&0o077)&&s.size<=4096,'A2D_A2C_MARKER_PRIVATE_UNKNOWN');
 const raw=await readFile(path),v=strictJSONObject(raw.toString());must(v.scope===A2C_SCOPE&&/^[a-f0-9]{24}$/.test(v.attempt??'')&&/^[a-f0-9]{40}$/.test(v.sourceRevision??'')&&/^[a-f0-9]{40}$/.test(v.approvedCodeRevision??''),'A2D_A2C_MARKER_UNKNOWN');
 return {[path]:sha(raw)};
}
export function classifyAcquisition(result){
 const base={exitCode:Number.isInteger(result.code)?result.code:null,timedOut:result.timedOut===true,overflow:result.overflow===true};
 if(result.timedOut)return {...base,category:'DOWNLOAD_TIMEOUT'};
 if(result.overflow)return {...base,category:'DOWNLOAD_OUTPUT_OVERFLOW'};
 const text=(result.stdout+'\n'+result.stderr).toLowerCase();
 const hints=[['DIGEST_VERIFICATION_FAILURE',/digest.*(?:mismatch|verification failed)|unexpected digest/],['REGISTRY_RATE_LIMIT',/toomanyrequests|too many requests|429/],['DIGEST_UNAVAILABLE',/manifest unknown|manifest.*not found|not found/],['REGISTRY_AUTH_DENIED',/unauthorized|authentication required|denied/],['NETWORK_OR_TLS_FAILURE',/no such host|tls handshake|certificate|connection refused|network is unreachable|i\/o timeout/]];
 const found=hints.filter(([,re])=>re.test(text));return {...base,category:result.code===0?'COMMAND_COMPLETE':found.length===1?found[0][0]:'DOWNLOAD_FAILURE_UNCLASSIFIED'};
}
function absent(result,ref){
 // An arbitrary inspect error/403/daemon failure is NEVER proof of cache absence.
 return result.code===1&&result.timedOut===false&&result.overflow===false&&['','[]'].includes(result.stdout.trim())&&[
  'Error response from daemon: No such image: '+ref,'Error: No such image: '+ref
 ].includes(result.stderr.trim());
}
export function verifiedImage(result,key){
 validateProcessCompletion(result,{limit:1048576});
 // Native parse FIRST prevents wrapper syntax from accepting trailing object members.
 let rows;try{rows=JSON.parse(result.stdout);}catch{must(false,'A2D_IMAGE_JSON_INVALID');}
 must(Array.isArray(rows),'A2D_IMAGE_ARRAY_REQUIRED');strictJSONObject('{"rows":'+result.stdout+'}');
 const id=validateBase(rows,BASES[key].ref),row=rows[0];
 must(!row.Variant||row.Variant==='v1','A2D_BASE_VARIANT_UNKNOWN');
 let descriptor=null;if(row.Descriptor){const d=row.Descriptor;must(/^sha256:[a-f0-9]{64}$/.test(d.digest??'')&&Number.isSafeInteger(d.size)&&d.size>0&&['application/vnd.oci.image.index.v1+json','application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.list.v2+json','application/vnd.docker.distribution.manifest.v2+json'].includes(d.mediaType),'A2D_DESCRIPTOR_INVALID');descriptor={digest:d.digest,mediaType:d.mediaType,size:d.size};}
 return {id,repositoryDigest:A2D_BASES[key].ref,platform:'linux/amd64',identityMeaning:'DOCKER_VERIFIED_REPODIGEST_PLATFORM_AND_LOCAL_ID_NOT_RAW_CHILD_PROOF',descriptor};
}
export function validateDockerPlatformAPI(result){
 validateProcessCompletion(result,{limit:1048576});const v=strictJSONObject(result.stdout),api=part=>{const m=/^1\.([0-9]{2,3})$/.exec(part??'');return m&&+m[1]>=49;};
 must(api(v.Client?.ApiVersion)&&api(v.Server?.ApiVersion),'A2D_PLATFORM_INSPECT_API_1_49_REQUIRED');return {clientAPI:v.Client.ApiVersion,serverAPI:v.Server.ApiVersion};
}
export async function acquirePinnedBases({command,save,directory,budget,beforeDownload,claim=claimOnce,onRecord=()=>{}}={}){
 validateApprovedPins();const acquired={};
 const version=await command(['version','--format','{{json .}}'],{timeout:Math.min(30000,budget()),limit:1048576});await save('docker-platform-api',version,true);validateDockerPlatformAPI(version);
 for(const key of ['runtime','builder']){
  const pin=A2D_BASES[key],record={status:'ATTEMPTED',stage:'LOCAL_INSPECT',pull:'NOT_ATTEMPTED',platform:'linux/amd64',repositoryDigest:pin.ref};
  const publish=async()=>{onRecord(key,structuredClone(record));await save('base-'+key+'-acquisition',record);};
  const call=async(args,stage,timeout=30000)=>{const r=await command(args,{timeout:Math.min(timeout,budget()),limit:1048576});await save('base-'+key+'-'+stage,r,true);return r;};
  try{
   const args=['image','inspect','--platform','linux/amd64',pin.ref];let result=await call(args,'local-inspect');
   if(absent(result,pin.ref)){
    await beforeDownload(key);await claim(directory+'/base-'+key+'-download.marker',{scope:A2D_SCOPE,repositoryDigest:pin.ref});
    record.pull='ATTEMPTED';record.stage='PINNED_DOWNLOAD';await publish();
    const pulled=await call(['pull','--platform','linux/amd64',pin.ref],'pull',600000);record.download=classifyAcquisition(pulled);
    must(pulled.code===0&&pulled.timedOut===false&&pulled.overflow===false,'A2D_'+record.download.category);
    validateProcessCompletion(pulled,{limit:1048576});
    // Docker validates content; retain exact top-level digest separately from selected local ID.
    const digests=[...pulled.stdout.matchAll(/^Digest:\s*(sha256:[a-f0-9]{64})\s*$/gm)].map(x=>x[1]);
    must(digests.length===1&&digests[0]===pin.ref.split('@')[1],'A2D_PULL_DIGEST_UNVERIFIED');
    record.pull='COMPLETE';record.stage='DOWNLOADED_INSPECT';result=await call(args,'downloaded-inspect');
   }else record.pull='SKIPPED_LOCAL_PROOF_REQUIRED';
   acquired[key]=verifiedImage(result,key);Object.assign(record,acquired[key],{status:'PASS',stage:'COMPLETE'});
  }catch(error){record.status='STOP_NO_RETRY';record.failure=/^A2[CD]_[A-Z0-9_]{1,96}$/.test(error?.code??'')?error.code:'A2D_ACQUISITION_UNKNOWN';await publish();throw error;}
  await publish();
 }
 return acquired;
}
