import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {constants} from 'node:fs';
import {access,copyFile,lstat,mkdir,readFile,readdir,readlink,symlink,writeFile} from 'node:fs/promises';
import {basename,join} from 'node:path';
import assert from 'node:assert/strict';

const [inputs,builder,runtime]=process.argv.slice(2);
assert.equal(process.argv.length,5);
const lock=JSON.parse(await readFile(new URL('./v2-custom-base-closure.json',import.meta.url)));
assert.equal(lock.architecture,'amd64');
const scratch='/tmp/oldx-runtime-packages';
const runtimePackages=new Set(lock.runtimePackages);
const verify=async(path,sha,size)=>{
 const bytes=await readFile(path);
 if(size!==undefined)assert.equal(bytes.length,Number(size));
 assert.equal(createHash('sha256').update(bytes).digest('hex'),sha);
};
const run=(file,args)=>execFileSync(file,args,{stdio:'inherit',timeout:120000});

for(const dir of [builder,runtime,scratch])await mkdir(dir);
for(const root of [builder,runtime]){
 await mkdir(join(root,'usr'));
 const links=root===builder?['bin','sbin','lib','lib64']:['lib','lib64'];
 for(const dir of links)await symlink('usr/'+dir,join(root,dir));
}
for(const [name,pkg]of Object.entries(lock.packages)){
 const deb=join(inputs,basename(pkg.Filename));
 await verify(deb,pkg.SHA256,pkg.Size);
 run('/usr/bin/dpkg-deb',['-x',deb,builder]);
 if(runtimePackages.has(name))run('/usr/bin/dpkg-deb',['-x',deb,scratch]);
}
await symlink('dash',join(builder,'usr/bin/sh')).catch(async error=>{
 if(error.code!=='EEXIST')throw error;
 assert.equal(await readlink(join(builder,'usr/bin/sh')),'dash');
});
const source=join(inputs,lock.node.sourcePath);
await verify(source,lock.node.sha256);
// The compiler root provides the locked tar, xz and glibc used to unpack Node.
await copyFile(source,join(builder,'node-source.tar.xz'),constants.COPYFILE_EXCL);

const lib='usr/lib/x86_64-linux-gnu';
await mkdir(join(runtime,lib),{recursive:true});
const selected=new Set(lock.runtimeLibraries);
for(const name of selected){
 assert.equal(name,basename(name));
 const src=join(scratch,lib,name),dst=join(runtime,lib,name);
 if((await lstat(src)).isSymbolicLink()){
  const link=await readlink(src);
  assert.ok(selected.has(link));
  await symlink(link,dst);
 }else{
  assert.ok((await lstat(src)).isFile());
  await copyFile(src,dst,constants.COPYFILE_EXCL);
 }
}
await mkdir(join(runtime,'usr/lib64'));
await symlink('../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2',join(runtime,'usr/lib64/ld-linux-x86-64.so.2'));
await access(join(runtime,'lib64/ld-linux-x86-64.so.2'));
const mozilla=join(scratch,'usr/share/ca-certificates/mozilla');
const certs=(await readdir(mozilla)).filter(name=>name.endsWith('.crt')).sort();
assert.ok(certs.length>0);
const bundle=await Promise.all(certs.map(name=>readFile(join(mozilla,name),'utf8')));
await mkdir(join(runtime,'etc/ssl/certs'),{recursive:true});
await writeFile(join(runtime,'etc/ssl/certs/ca-certificates.crt'),bundle.map(cert=>cert.trim()+'\n').join(''),{flag:'wx'});
await writeFile(join(runtime,'etc/passwd'),'nonroot:x:65532:65532:Nonroot:/nonexistent:/sbin/nologin\n',{flag:'wx'});
await writeFile(join(runtime,'etc/group'),'nonroot:x:65532:\n',{flag:'wx'});
await writeFile(join(runtime,'etc/nsswitch.conf'),'passwd: files\ngroup: files\nhosts: files dns\n',{flag:'wx'});
await writeFile(join(runtime,'etc/ssl/openssl.cnf'),
 'openssl_conf = openssl_init\n[openssl_init]\nproviders = providers\n[providers]\ndefault = default_provider\n[default_provider]\nactivate = 1\n',{flag:'wx'});
