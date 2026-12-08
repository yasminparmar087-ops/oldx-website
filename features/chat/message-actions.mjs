export function confirmDeleteMessage(view,translate,remove){
 if(view.confirm(translate('market.provider.confirmDeleteMessageForEveryone')))return remove();
}

// A button provides the same actions to keyboard and assistive technology.
export function mountMessageActions({root,bubble,translate,hide,remove,disabled=false}){
 const view=root.defaultView,trigger=root.createElement('button'),actions=root.createElement('div');
 trigger.type='button';trigger.textContent='⋯';
 trigger.disabled=disabled;
 trigger.setAttribute('aria-label',translate('market.chatOptions'));
 trigger.dataset.i18nAriaLabel='market.chatOptions';
 trigger.setAttribute('aria-expanded','false');
 bubble.classList.add('oldx-message-actions');
 actions.hidden=true;
 let press=null;
 function stop(){
  if(press)view.clearTimeout(press.timer);
  press=null;
 }
 function toggle(open){
  if(trigger.disabled)return;
  actions.hidden=!open;trigger.setAttribute('aria-expanded',String(open));
  if(open)actions.firstElementChild.focus();else trigger.focus();
 }
 function add(key,work){
  const button=root.createElement('button');
  button.type='button';button.dataset.i18n=key;button.textContent=translate(key);
  button.addEventListener('click',()=>{toggle(false);work();});
  actions.append(button);
 }
 add('market.provider.hideMessage',hide);
 if(remove)add('market.provider.deleteMessageForEveryone',()=>confirmDeleteMessage(view,translate,remove));
 trigger.addEventListener('click',()=>toggle(actions.hidden));
 bubble.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&!actions.hidden){event.stopPropagation();toggle(false);}
 });
 bubble.addEventListener('pointerdown',event=>{
  if(trigger.disabled||event.button!==0||event.target.closest('button')||!event.isPrimary)return;
  stop();
  const {clientX:x,clientY:y,pointerId}=event;
  press={x,y,pointerId,timer:view.setTimeout(()=>{
   press=null;
   if(bubble.isConnected&&bubble.getClientRects().length)toggle(true);
  },500)};
 });
 bubble.addEventListener('pointermove',event=>{
  if(press?.pointerId===event.pointerId&&Math.hypot(event.clientX-press.x,event.clientY-press.y)>10)stop();
 });
 for(const type of ['pointerup','pointercancel','pointerleave','lostpointercapture'])
  bubble.addEventListener(type,event=>{if(press?.pointerId===event.pointerId)stop();});
 bubble.addEventListener('contextmenu',event=>{
  if(trigger.disabled||event.target.closest('button'))return;
  event.preventDefault();stop();toggle(true);
 });
 bubble.append(trigger,actions);
}
