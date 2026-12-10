import assert from 'node:assert/strict';
import {access,readFile} from 'node:fs/promises';
import {getCACertificates} from 'node:tls';
import {zstdCompressSync,zstdDecompressSync} from 'node:zlib';

assert.equal(process.getuid(),65532);
assert.equal(process.getgid(),65532);
assert.equal(process.argv[2],process.version);
assert.match(process.versions.openssl,/^3\.5\.10(?:$|[-+])/);
const payload=Buffer.from('step05 base runtime smoke');
assert.deepEqual(zstdDecompressSync(zstdCompressSync(payload)),payload);
assert.equal(process.env.SSL_CERT_FILE,'/etc/ssl/certs/ca-certificates.crt');
assert.equal(process.env.SSL_CERT_DIR,'/etc/ssl/certs');
await access(process.env.SSL_CERT_DIR);
assert.ok(getCACertificates('system').length>0);
const maps=await readFile('/proc/self/maps','utf8');
for(const basename of ['libssl.so.3','libcrypto.so.3','libzstd.so.1.5.7']){
 assert.ok(maps.split('\n').some(line=>line.endsWith('/usr/lib/x86_64-linux-gnu/'+basename)));
}
for(const forbidden of ['/bin/sh','/usr/bin/npm','/usr/bin/gcc','/usr/bin/dpkg','/usr/bin/tar','/usr/bin/xz','/node-source.tar.xz']){
 await assert.rejects(access(forbidden),{code:'ENOENT'});
}
console.log('V2_BASE_RUNTIME Smoke PASS');
