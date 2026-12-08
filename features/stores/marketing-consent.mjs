const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(value);
const revision=value=>Number.isSafeInteger(value)&&value>0;
const exact=(value,keys)=>value&&Object.getPrototypeOf(value)===Object.prototype&&
 Reflect.ownKeys(value).length===keys.length&&keys.every(key=>Object.hasOwn(Object.getOwnPropertyDescriptor(value,key)??{},'value'));

export function marketingContact(value){
 return exact(value,['type','number'])&&['mobile','whatsapp'].includes(value.type)&&
  typeof value.number==='string'&&/^\+[1-9][0-9]{7,14}$/.test(value.number)
  ?{type:value.type,number:value.number}:null;
}

export function marketingConsent(value){
 if(!exact(value,['ownerName','contact','photos']))return null;
 const {ownerName,contact,photos}=value;
 if(ownerName!==null&&(typeof ownerName!=='string'||ownerName!==ownerName.trim()||
   !/^[\p{L}\p{M}\p{N} .’'-]{1,64}$/u.test(ownerName)||!/[\p{L}\p{N}]/u.test(ownerName)))return null;
 const number=contact===null?null:marketingContact(contact);
 if(contact!==null&&!number||!Array.isArray(photos)||photos.length>3)return null;
 const selections=[];
 for(const photo of photos){
  if(!exact(photo,['productId','productRevision','photoRevision','imageId','version'])||
     !id(photo.productId)||![photo.productRevision,photo.photoRevision,photo.version].every(revision)||
     typeof photo.imageId!=='string'||!/^[A-Za-z0-9_-]{20,80}$/.test(photo.imageId)||
     selections.some(value=>value.imageId===photo.imageId))return null;
  const {productId,productRevision,photoRevision,imageId,version}=photo;
  selections.push({productId,productRevision,photoRevision,imageId,version});
 }
 return {ownerName,contact:number,photos:selections};
}

export function retainedMarketing(previous,current){
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 return {
  ownerName:previous?.ownerName===current?.ownerName?current?.ownerName??null:null,
  contact:same(previous?.contact,current?.contact)?current?.contact??null:null,
  photos:(previous?.photos??[]).filter(photo=>current?.photos.some(next=>same(next,photo)))
 };
}
