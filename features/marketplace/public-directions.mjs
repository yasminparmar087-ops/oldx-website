import {createBoundedRead} from '../shared/bounded-read.mjs';

import {projectPublicLocation} from './public-read-client.mjs';

function projectDirections(value,input){
 const point=projectPublicLocation(value,input);
 if(!point)return null;
 const {latitudeE6,longitudeE6,precision}=point;
 const url=new URL('https://www.google.com/maps/dir/');
 url.searchParams.set('api','1');
 url.searchParams.set('destination',`${(latitudeE6/1e6).toFixed(6)},${(longitudeE6/1e6).toFixed(6)}`);
 return {href:url.href,precision};
}

// The injected reader returns only the independently approved public point for
// the exact currently published revision. It receives no buyer location or token.
export function bindPublicDirections({anchor,kind,readPublicLocation,translate,revalidateOnClick=false}){
 if(!anchor||typeof readPublicLocation!=='function')return null;
 let scope=null,label=translate,current=null,handoffScope=null;
 function render(){
  anchor.hidden=!current;
  if(current){
   if(!revalidateOnClick)anchor.href=current.href;
   anchor.textContent=label(current.precision==='approximate'?'market.maps.approximate':'market.maps.directions');
  }else anchor.removeAttribute('href');
 }
 anchor.target='_blank';
 anchor.rel='noopener noreferrer';
 if(revalidateOnClick){
  anchor.removeAttribute('href');
  anchor.setAttribute('role','button');
  anchor.tabIndex=0;
 }
 function activate(event){
  event.preventDefault();
  if(!current||!scope||handoffScope)return;
  handoffScope=scope;
  void reader.load(scope);
 }
 function keydown(event){
  if(event.key==='Enter'||event.key===' ')activate(event);
 }
 if(revalidateOnClick){
  anchor.addEventListener('click',activate);
  anchor.addEventListener('keydown',keydown);
 }
 const reader=createBoundedRead({read:readPublicLocation,project:projectDirections,onChange(state){
  current=state.status==='ready'?state.snapshot:null;
  render();
  if(state.status==='loading')return;
  const requested=handoffScope;
  handoffScope=null;
  if(current&&requested&&requested===scope){
   const link=anchor.ownerDocument.createElement('a');
   link.href=current.href;
   link.rel='noopener noreferrer';
   link.target='_self';
   link.click();
  }
 }});
 render();
 return Object.freeze({
  setScope(profile){
   const next=profile?.kind===kind?{kind,id:profile.id,revision:profile.revision}:null;
   if(next?.id===scope?.id&&next?.revision===scope?.revision)return;
   handoffScope=null;scope=next;
   if(next)return reader.load(next);
   reader.clear();
  },
  setTranslator(value){label=value;render();},
  clear(){scope=null;handoffScope=null;reader.clear();},
  destroy(){
   scope=null;handoffScope=null;reader.clear();
   if(revalidateOnClick){
    anchor.removeEventListener('click',activate);
    anchor.removeEventListener('keydown',keydown);
   }
  }
 });
}

// An approved host supplies reviewed destination choices for the seller's scope.
// The form sends only the selected ID and explicit consent, never coordinates.
export function mountLocationConsent({container,kind,choices,translate}){
 if(!container||!Array.isArray(choices)||!choices.length)return null;
 const root=container.ownerDocument;
 const field=root.createElement('fieldset');
 field.className='space-y-2';
 const legend=root.createElement('legend'),pickerLabel=root.createElement('label'),picker=root.createElement('select');
 const blank=root.createElement('option');
 blank.value='';
 picker.append(blank);
 pickerLabel.append(picker);
 const choicesById=new Map();
 for(const choice of choices){
  if(!choice||typeof choice.destinationId!=='string'||!/^[A-Za-z0-9_-]{1,100}$/.test(choice.destinationId)||
     typeof choice.label!=='string'||!choice.label.trim()||choice.label.length>120||
     choicesById.has(choice.destinationId)||kind==='store'&&choice.exactAllowed!==true)continue;
  const option=root.createElement('option');
  option.value=choice.destinationId;
  option.textContent=choice.label;
  picker.append(option);
  choicesById.set(choice.destinationId,choice.exactAllowed===true);
 }
 if(!choicesById.size)return null;
 const consentLabel=root.createElement('label'),consent=root.createElement('input');
 const caption=root.createElement('span'),pickerCaption=root.createElement('span');
 consent.type='checkbox';
 pickerLabel.prepend(pickerCaption);
 consentLabel.append(consent,caption);
 field.append(legend,pickerLabel,consentLabel);
 container.append(field);
 function update(){
  consentLabel.hidden=choicesById.get(picker.value)!==true;
  consent.disabled=consentLabel.hidden;
  if(consent.disabled)consent.checked=false;
 }
 picker.addEventListener('change',()=>{consent.checked=false;update();});
 function setTranslator(t){
  legend.textContent=t('market.maps.publicDestination');
  pickerCaption.textContent=t('market.maps.destinationChoice');
  blank.textContent=t('market.maps.noDestination');
  caption.textContent=t(kind==='store'?'market.maps.consentEntrance':'market.maps.consentPickup');
 }
 setTranslator(translate);update();
 return Object.freeze({
  read(){
   if(!choicesById.has(picker.value)||kind==='store'&&!consent.checked)return null;
   return {destinationId:picker.value,exact:consent.checked};
  },
  restore(value){
   picker.value=choicesById.has(value?.destinationId)?value.destinationId:'';
   consent.checked=value?.exact===true;
   update();
  },
  setTranslator,
  destroy(){field.remove();}
 });
}
