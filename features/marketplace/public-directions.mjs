import {createBoundedRead} from '../shared/bounded-read.mjs';

function projectDirections(value,{kind,id,revision}){
 if(!value||Object.getPrototypeOf(value)!==Object.prototype||
    Reflect.ownKeys(value).length!==6)return null;
 const fields=['kind','id','revision','precision','latitudeE6','longitudeE6'];
 if(!fields.every(key=>Object.hasOwn(Object.getOwnPropertyDescriptor(value,key)??{},'value')))return null;
 const {latitudeE6,longitudeE6,precision}=value;
 if(value.kind!==kind||value.id!==id||value.revision!==revision||
    !['approximate','exact'].includes(precision)||
    !Number.isInteger(latitudeE6)||Math.abs(latitudeE6)>90000000||
    !Number.isInteger(longitudeE6)||Math.abs(longitudeE6)>180000000||
    latitudeE6===0&&longitudeE6===0||
    precision==='approximate'&&(latitudeE6%10000!==0||longitudeE6%10000!==0))return null;
 const url=new URL('https://www.google.com/maps/dir/');
 url.searchParams.set('api','1');
 url.searchParams.set('destination',`${(latitudeE6/1e6).toFixed(6)},${(longitudeE6/1e6).toFixed(6)}`);
 return {href:url.href,precision};
}

// The injected reader returns only the independently approved public point for
// the exact currently published revision. It receives no buyer location or token.
export function bindPublicDirections({anchor,kind,readPublicLocation,translate}){
 if(!anchor||typeof readPublicLocation!=='function')return null;
 let scope=null,label=translate,current=null;
 function render(){
  anchor.hidden=!current;
  if(current){
   anchor.href=current.href;
   anchor.textContent=label(current.precision==='approximate'?'market.maps.approximate':'market.maps.directions');
  }else anchor.removeAttribute('href');
 }
 anchor.target='_blank';
 anchor.rel='noopener noreferrer';
 const reader=createBoundedRead({read:readPublicLocation,project:projectDirections,onChange(state){
  current=state.status==='ready'?state.snapshot:null;
  render();
 }});
 render();
 return Object.freeze({
  setScope(profile){
   const next=profile?.kind===kind?{kind,id:profile.id,revision:profile.revision}:null;
   if(next?.id===scope?.id&&next?.revision===scope?.revision)return;
   scope=next;
   if(next)return reader.load(next);
   reader.clear();
  },
  setTranslator(value){label=value;render();},
  clear(){scope=null;reader.clear();}
 });
}
