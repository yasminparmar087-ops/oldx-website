import {boundedCommand,must} from './step05-four-role-candidate-support.mjs';
import {WINDOWS_STORAGE_SCRIPT,MIN_FREE} from './step05-stage-a2c-preflight.mjs';
import {WINDOWS_STORAGE_SCHEMA,strictJSONObject,validateProcessCompletion} from './step05-stage-a2c-subprocess-contract.mjs';
export function validateWindowsStorage(result){
 const diagnostic=validateProcessCompletion(result),v=strictJSONObject(result.stdout);
 const keys=['schema','status','phase','distroMatchCount','distro','drive','driveReady','freeBytes','totalBytes'];
 must(Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k))&&v.schema===WINDOWS_STORAGE_SCHEMA&&v.status==='PASS'&&v.phase==='COMPLETE','A2C_WINDOWS_STORAGE_SCHEMA');
 must(v.distroMatchCount===1&&v.distro==='OLDX-Ubuntu-24.04'&&v.drive==='D'&&v.driveReady===true,'A2C_WINDOWS_STORAGE_IDENTITY');
 must(Number.isSafeInteger(v.freeBytes)&&Number.isSafeInteger(v.totalBytes)&&v.freeBytes>=0&&v.totalBytes>0&&v.freeBytes<=v.totalBytes,'A2C_WINDOWS_STORAGE_CAPACITY_INVALID');
 must(v.freeBytes>=MIN_FREE,'A2C_WINDOWS_PHYSICAL_DISK_BELOW_24_GIB');
 return {distro:v.distro,drive:v.drive,freeBytes:v.freeBytes,totalBytes:v.totalBytes,diagnostic};
}
// This is the actual runner path. Tests inject ONLY the bounded child transport.
export async function readWindowsStorage({transport=boundedCommand,env=process.env}={}){
 const result=await transport('/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe',
  ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(WINDOWS_STORAGE_SCRIPT,'utf16le').toString('base64')],
  {timeout:12000,limit:8192,env:{PATH:env.PATH,WSL_INTEROP:env.WSL_INTEROP??'',WSL_DISTRO_NAME:'OLDX-Ubuntu-24.04'}});
 return validateWindowsStorage(result);
}
