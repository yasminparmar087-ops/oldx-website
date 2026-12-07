import {mountAdminUsers,mountAdminProducts,mountAdminStores,mountAdminProviders} from './users-panel.mjs';
import {mountAdminAnnouncements} from './announcements.mjs';

export function mountAdminWorkspace({root=document,auth,flags={},fetchImpl}={}){
 const navigation=[...root.querySelectorAll('[data-admin-go]')];
 const views=[...root.querySelectorAll('[data-admin-view]')];
 const menuButtons=[...root.querySelectorAll('[data-admin-menu]')];
 const themeButtons=[...root.querySelectorAll('[data-admin-theme]')];
 const signout=root.querySelector('[data-admin-signout]');
 let menuFocus=null;
 function menu(open,trigger){
  root.body.classList.toggle('menuopen',open);
  for(const button of menuButtons)button.setAttribute('aria-expanded',String(open));
  if(open){
   menuFocus=trigger;
   root.querySelector('#adminSidebar [aria-current=page]')?.focus();
  }else if(menuFocus){menuFocus.focus();menuFocus=null;}
 }
 function select(key,{focus=true}={}){
  const current=views.find(node=>node.dataset.adminView===key);
  if(!current)return;
  for(const view of views){
   view.hidden=view!==current;
   view.toggleAttribute('data-admin-active',view===current);
  }
  for(const button of navigation){
   if(button.dataset.adminGo===key)button.setAttribute('aria-current','page');
   else button.removeAttribute('aria-current');
  }
  menu(false);
  if(focus)current.querySelector('h1')?.focus();
 }
 for(const button of navigation)button.addEventListener('click',()=>select(button.dataset.adminGo));
 for(const button of menuButtons)button.addEventListener('click',()=>menu(!root.body.classList.contains('menuopen'),button));
 root.querySelector('[data-admin-close]').addEventListener('click',()=>menu(false));
 root.addEventListener('keydown',event=>{if(event.key==='Escape'&&menuFocus)menu(false);});
 for(const button of themeButtons)button.addEventListener('click',()=>{
  const dark=root.body.classList.toggle('dark');
  for(const control of themeButtons)control.setAttribute('aria-pressed',String(dark));
 });
 select('dashboard',{focus:false});
 if(auth?.app?.options?.projectId==='oldx-staging'){
  signout.addEventListener('click',()=>{void auth.signOut().catch(()=>{});});
  auth.onIdTokenChanged?.(user=>{signout.hidden=!user;});
  for(const [mount,enabled] of [[mountAdminUsers,flags.users],[mountAdminProducts,flags.products],
   [mountAdminStores,flags.stores],[mountAdminProviders,flags.providers]])
   mount({enabled,root,auth,fetchImpl});
 }
 mountAdminAnnouncements({root,auth,enabled:flags.notifications===true,fetchImpl});
}

if(typeof document!=='undefined'&&document.querySelector('[data-admin-view=dashboard]')){
 let auth;
 if(window.OLDX_FIREBASE_CONFIG?.projectId==='oldx-staging'&&window.firebase){
  if(!firebase.apps.length)firebase.initializeApp(window.OLDX_FIREBASE_CONFIG);
  auth=firebase.auth();
 }
 mountAdminWorkspace({auth,flags:{
  users:window.OLDX_ADMIN_USERS_ENABLED,
  products:window.OLDX_ADMIN_PRODUCTS_ENABLED,
  stores:window.OLDX_ADMIN_STORES_ENABLED,
  providers:window.OLDX_ADMIN_PROVIDERS_ENABLED,
  notifications:window.OLDX_ADMIN_NOTIFICATIONS_ENABLED
 }});
}
