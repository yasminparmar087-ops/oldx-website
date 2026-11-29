// JS import-side-effect guard; Docker network=none/nonroot remain mandatory.
import net from 'node:net';import tls from 'node:tls';import dns from 'node:dns';import http from 'node:http';import https from 'node:https';
import dgram from 'node:dgram';import child from 'node:child_process';import workers from 'node:worker_threads';
import fs from 'node:fs';import fsp from 'node:fs/promises';import timers from 'node:timers';import {syncBuiltinESMExports} from 'node:module';
export function installBuildGuard(){
 let denied=0;const blocked=()=>{denied++;const error=Error('IMPORT_SIDE_EFFECT_DENIED');error.code='IMPORT_SIDE_EFFECT_DENIED';throw error;};
 const logMethods=['log','warn','error','info','debug'],logs=Object.fromEntries(logMethods.map(k=>[k,console[k]]));
 const stdout=process.stdout.write,stderr=process.stderr.write;
 for(const k of logMethods)console[k]=blocked;process.stdout.write=blocked;process.stderr.write=blocked;
 globalThis.fetch=blocked;
 for(const [obj,names]of [[net,['connect','createConnection']],[tls,['connect']],[dns,['lookup','resolve','resolve4','resolve6']],
  [dns.promises,['lookup','resolve','resolve4','resolve6']],[http,['request','get']],[https,['request','get']],[dgram,['createSocket']],
  [child,['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']],[workers,['Worker']]])for(const name of names)obj[name]=blocked;
 net.Socket.prototype.connect=blocked;net.Server.prototype.listen=blocked;
 process.exit=blocked;process.abort=blocked;process.kill=blocked;
 const credential=path=>/\/run\/oldx\/|application_default_credentials|(?:credentials|access_tokens)\.db|\.config[\\/]gcloud/.test(String(path));
 for(const [obj,names]of [[fs,['readFile','readFileSync','open','openSync']],[fsp,['readFile','open']]])for(const name of names){
  const original=obj[name];obj[name]=function(path,...args){if(credential(path))blocked();if(name.startsWith('open')&&args[0]!==undefined&&args[0]!=='r'&&args[0]!==0)blocked();return original.call(this,path,...args);};
 }
 for(const obj of [fs,fsp])for(const name of ['writeFile','writeFileSync','appendFile','appendFileSync','createWriteStream','mkdir','mkdirSync','rm','rmSync','unlink','unlinkSync','rename','renameSync','chmod','chmodSync','chown','chownSync','symlink','symlinkSync','link','linkSync','truncate','truncateSync'])if(obj[name])obj[name]=blocked;
 const pending=new Set(),set=globalThis.setTimeout,clear=globalThis.clearTimeout;
 const setTracked=(callback,ms,...args)=>{let handle;handle=set(()=>{pending.delete(handle);callback(...args);},ms);pending.add(handle);return handle;};
 const clearTracked=handle=>{pending.delete(handle);clear(handle);};
 globalThis.setInterval=timers.setInterval=blocked;
 globalThis.setTimeout=timers.setTimeout=setTracked;globalThis.clearTimeout=timers.clearTimeout=clearTracked;
 syncBuiltinESMExports();
 return {finish(){const active=pending.size;for(const handle of pending)clear(handle);pending.clear();for(const k of logMethods)console[k]=logs[k];process.stdout.write=stdout;process.stderr.write=stderr;return {denied,activeTimers:active};}};
}
