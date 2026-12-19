// Offline only. No SDK, build submission, deployment or approval parsing.
import assert from 'node:assert/strict';
import {createPublicKey} from 'node:crypto';
import {readFile, writeFile, mkdir, unlink, readdir} from 'node:fs/promises';
import {resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {prepareMvp} from './step05-mvp.mjs';
import {prepareCandidateContext,digest} from './step05-four-role-packaging.mjs';
import {RUNTIME_BASE,ROLES} from './step05-four-role-package-policy.mjs';
import {c2Crc32c} from './c2-kms-request-signing.mjs';
import {H2S_VERSION,H2S_ALGORITHM} from './c2-h2-independent-kms-version-status.mjs';

const root=fileURLToPath(new URL('../',import.meta.url)), dir='deployment/four-role/';
const project='bajuto-step05-synth', number='888378486197', region='asia-south1';
const repo=region+'-docker.pkg.dev/'+project+'/'+project+'-images';
const builder='bajuto-step05-build@'+project+'.iam.gserviceaccount.com';
const write=(file,obj)=>writeFile(file,JSON.stringify(obj,null,2)+'\n',{flag:'wx'});
const load=async path=>JSON.parse(await readFile(path));
const stale=/oldx-staging|38472235077|lqpaz3pd5a|617bd70c5bba|gcr\.io\/distroless\/nodejs24|117895620693652440439/;

export function publicPin(p) {
  assert.equal(p.name,H2S_VERSION.replace('oldx-staging',project));
  assert.equal(p.algorithm,H2S_ALGORITHM);
  assert.equal(p.protectionLevel,'SOFTWARE');
  assert.match(p.pem,/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?$/);
  assert.equal(c2Crc32c(Buffer.from(p.pem)),p.pemCrc32c);
  const key=createPublicKey(p.pem);
  assert.equal(key.asymmetricKeyType,'rsa');
  assert.equal(key.asymmetricKeyDetails.modulusLength,2048);
  assert.equal(key.asymmetricKeyDetails.publicExponent,65537n);
  return digest(key.export({type:'spki',format:'der'}));
}

async function context(role,folder,revision,projection,base,routeBaseRevision) {
  // Derive the audited COPY allowlist from the existing packager. Keep its legacy API sealed.
  await prepareCandidateContext({root,role,target:folder,sourceRevision:revision});
  const path=f=>resolve(folder,f), file=dir+'source-provenance.json';
  const prov=await load(path(file));
  for(const f of [dir+'manifest.json',dir+'runtime-config.example.json']){
    await unlink(path(f));
    delete prov.inputs[f];
  }
  for(const f of Object.keys(prov.inputs)){
    const raw=await readFile(path(f),'utf8');
    assert.equal(digest(raw),prov.inputs[f]);
    const text=(projection.sources[f]??raw).replaceAll(RUNTIME_BASE,base);
    assert(!stale.test(text),f);
    if(f===dir+'Dockerfile.'+role)
      assert.equal(text.split('\n').filter(l=>l==='FROM --platform=linux/amd64 '+base).length,1);
    if(text!==raw)await writeFile(path(f),text);
    prov.inputs[f]=digest(text);
    if(f.endsWith('.mjs'))prov.files[f]=prov.inputs[f];
  }
  const packages=(await load(path(dir+role+'/package-lock.json'))).packages;
  for(const [name,p] of Object.entries(packages)){
    if(!name)continue;
    const url=new URL(p.resolved);
    assert.equal(url.origin,'https://registry.npmjs.org');
    assert(!url.username&&!url.password);
    assert.match(p.integrity,/^sha512-[A-Za-z0-9+/]+=*$/);
  }
  if(routeBaseRevision)prov.routeBaseRevision=routeBaseRevision;
  const bytes=JSON.stringify(prov,null,2)+'\n';
  await writeFile(path(file),bytes);
  const inventory=Object.entries({...prov.inputs,[file]:digest(bytes)}).sort()
    .map(([f,h])=>h+'  '+f+'\n').join('');
  await writeFile(path('SHA256SUMS'),inventory,{flag:'wx'});
  return {inventory:digest(inventory),provenance:digest(bytes)};
}

export async function prepareRelease(input,out,revision){
  const {target,publicKey}=input;
  assert.equal(target.project,project);
  assert.equal(target.number,number);
  assert.equal(target.kmsSpki,undefined);
  assert.match(target.run,/^r[a-f0-9]{24}$/);
  const pinned={...target,kmsSpki:publicPin(publicKey)};
  return prepareImages(pinned,out,revision);
}

// Separate source-only path. It cannot submit or renew the original build.
export async function prepareRouteRepair(retained,out,revision){
  assert.equal(retained.executionAllowed,false);
  assert.equal(retained.pinned.project,project);
  assert.equal(retained.pinned.number,number);
  assert.match(retained.revision,/^[a-f0-9]{40}$/);
  assert.match(revision,/^[a-f0-9]{40}$/);
  assert.notEqual(retained.revision,revision);
  assert.match(retained.pinned.run,/^r[a-f0-9]{24}$/);
  return prepareImages(retained.pinned,out,revision,retained);
}

async function prepareImages(pinned,out,revision,retained){
  const selected=retained?['mediator','gateway']:ROLES;
  const projection=await prepareMvp(pinned);
  const base=repo+'/oldx-step05-v2-custom-base@'+projection.manifest.runtimeBase;
  if(retained){
    assert.equal(retained.targetSha256,projection.targetSha256);
    assert.equal(retained.base,base);
  }
  const previous=await load(resolve(root,dir+'v2-four-role-private-off-build.request.json'));
  const source=resolve(out,'contexts'), proofs={},services={},images=[],steps=[];
  await mkdir(source);
  for(const role of selected){
    const service=projection.manifest.services[role].cloudRunServiceTemplate;
    const spec=service.spec.template.spec, container=spec.containers[0];
    const image=container.image.split('@')[0];
    assert(image.startsWith(repo+'/'));
    const tag=image+':'+pinned.run+(retained?'-route-'+revision.slice(0,12):'-off');
    images.push(tag);
    delete spec.volumes;
    delete container.volumeMounts;
    container.image=image+'@sha256:REVIEWED_DIGEST_REQUIRED';
    assert.deepEqual(container.env,[{name:'OLDX_H2AH_ENABLED',value:'false'}]);
    assert.equal(container.startupProbe.httpGet.path,'/health');
    services[role]=service;
    const proof=proofs[role]=await context(role,resolve(source,role),revision,projection,base,retained?.revision);
    const old=previous.steps.find(s=>s.id==='v2-build-'+role);
    const verify="cd /workspace/"+role+"\necho '"+proof.inventory+"  SHA256SUMS' | sha256sum -c -\nsha256sum --quiet -c SHA256SUMS\n";
    const script=old.script.replace(/^image=.*$/m,verify+"image='"+tag+"'")
      .replace('/v2-role-proof/'+role,'/workspace/'+role);
    assert(script.includes(verify)&&script.includes('context=\'/workspace/'+role+'\''));
    steps.push({...old,script});
  }
  const archive=resolve(out,'source.tgz');
  execFileSync('tar',['--sort=name','--mtime=@0','--owner=0','--group=0','--numeric-owner',
    '--mode=u=rwX,go=rX','-czf',archive,'-C',source,...selected]);
  const sha=digest(await readFile(archive));
  const storageSource={bucket:project+'-step05-v2-'+number,object:'step05/build/'+sha+'.tgz',
    generation:'VERIFIED_GENERATION_REQUIRED'};
  const build={source:{storageSource},serviceAccount:'projects/'+project+'/serviceAccounts/'+builder,
    images,steps,timeout:'4800s',queueTtl:'600s',options:{machineType:'E2_STANDARD_2',diskSizeGb:'100',
      logging:'CLOUD_LOGGING_ONLY',requestedVerifyOption:'VERIFIED',sourceProvenanceHash:['SHA256']}};
  const record={executionAllowed:false,revision,pinned,targetSha256:projection.targetSha256,
    sourceSha256:projection.sourceSha256,base,proofs,archiveSha256:sha,build,services};
  if(retained)record.routeBaseRevision=retained.revision;
  assert(!stale.test(JSON.stringify(record)),'legacy release reference');
  await write(resolve(out,'release.json'),record);
  return record;
}

if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  try{
    const out=resolve(process.argv[2]);
    assert.equal(process.versions.node.split('.')[0],'24');
    assert.deepEqual(await readdir(out),['input.json']);
    const prepare=process.argv[4]==='--route-repair'?prepareRouteRepair:prepareRelease;
    await prepare(await load(resolve(out,'input.json')),out,process.argv[3]);
  }catch{console.error('HOLD private source projection');process.exitCode=1;}
}
