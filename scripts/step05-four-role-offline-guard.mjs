// Test/candidate import preload: no outbound network, subprocesses or SDK credentials.
import net from 'node:net';import tls from 'node:tls';import dns from 'node:dns';
import http from 'node:http';import https from 'node:https';import dgram from 'node:dgram';
import child from 'node:child_process';import fs from 'node:fs';import fsp from 'node:fs/promises';
import {syncBuiltinESMExports} from 'node:module';
const deny=()=>{throw Error('OFFLINE_SIDE_EFFECT_DENIED');};
globalThis.fetch=deny;
for(const [obj,names]of [[net,['connect','createConnection']],[tls,['connect']],
 [dns,['resolve','resolve4','resolve6']],[dns.promises,['lookup','resolve','resolve4','resolve6']],
 [http,['request','get']],[https,['request','get']],[dgram,['createSocket']],
 [child,['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']]])for(const name of names)obj[name]=deny;
net.Socket.prototype.connect=deny;
dns.lookup=(host,options,callback)=>{if(host!=='127.0.0.1')deny();if(typeof options==='function')callback=options;queueMicrotask(()=>callback(null,'127.0.0.1',4));};
// Server binding is allowed exclusively on loopback in the source-only fixture.
const listen=net.Server.prototype.listen;
net.Server.prototype.listen=function(port,host,...args){if(host!=='0.0.0.0'&&host!=='127.0.0.1')deny();return listen.call(this,port,'127.0.0.1',...args);};
const restricted=value=>/\/run\/oldx\/(?:config|trust|cursor)|application_default_credentials|credentials\.db|access_tokens\.db|\.config[\\/]gcloud/.test(String(value));
for(const [obj,names]of [[fs,['readFile','readFileSync','open','openSync']],[fsp,['readFile','open']]])for(const name of names){
 const original=obj[name];obj[name]=function(path,...args){if(restricted(path))deny();return original.call(this,path,...args);};
}
syncBuiltinESMExports();
