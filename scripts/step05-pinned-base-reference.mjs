// A repository@digest is a Docker lookup address; returned local ID is separate proof.
import {A2D_BASES,validateApprovedPins} from './step05-stage-a2d-bases.mjs';
import {verifyA2EImage} from './step05-stage-a2e-bases.mjs';
import {must} from './step05-four-role-candidate-support.mjs';import {ROLES} from './step05-four-role-package-policy.mjs';
export function pinnedBasePair(key,expectedImageId){
 validateApprovedPins();must(typeof key==='string'&&Object.hasOwn(A2D_BASES,key)&&typeof expectedImageId==='string'&&/^sha256:[a-f0-9]{64}$/.test(expectedImageId),'A2F_PINNED_BASE_PAIR_INVALID');
 return Object.freeze({dockerLookupRef:A2D_BASES[key].ref,expectedImageId});
}
export async function inspectPinnedBase(call,key,expectedImageId,stage='PINNED-BASE'){
 const pair=pinnedBasePair(key,expectedImageId),result=await call(['image','inspect','--platform','linux/amd64',pair.dockerLookupRef],stage);
 must(result?.code===0&&result.timedOut===false&&result.overflow===false,'A2F_'+key.toUpperCase()+'_PINNED_INSPECT_INCOMPLETE');
 return Object.freeze({...verifyA2EImage(result,key,pair.expectedImageId),...pair});
}
export async function inspectPinnedBases(call,bases,stage='BASES'){
 must(bases&&Object.keys(bases).length===2&&['runtime','builder'].every(k=>Object.hasOwn(bases,k)),'A2F_BASE_SET_INVALID');const verified={};
 for(const key of ['runtime','builder']){const old=bases[key];must(old&&typeof old==='object'&&!Array.isArray(old),'A2F_BASE_PAIR_INCONSISTENT');const expected=old.expectedImageId??old.id,pair=pinnedBasePair(key,expected);
  must((old.id==null||old.id===expected)&&(old.dockerLookupRef==null||old.dockerLookupRef===pair.dockerLookupRef),'A2F_BASE_PAIR_INCONSISTENT');
  verified[key]=await inspectPinnedBase(call,key,expected,stage+'-'+key+'-RECHECK');
 }return verified;
}
export function containerLookup({expectedImageId,dockerLookupRef,kind,role}){
 must(/^sha256:[a-f0-9]{64}$/.test(expectedImageId??''),'A2F_EXPECTED_IMAGE_ID_INVALID');
 if(dockerLookupRef===undefined)return expectedImageId; // Existing candidate/local-ID policy unchanged.
 const key=kind==='node'&&role==='base-builder'?'builder':(kind==='node'&&role==='base-runtime')||(kind==='source'&&ROLES.includes(role))?'runtime':null;
 must(key&&dockerLookupRef===pinnedBasePair(key,expectedImageId).dockerLookupRef,'A2F_CONTAINER_LOOKUP_NOT_APPROVED');return dockerLookupRef;
}
