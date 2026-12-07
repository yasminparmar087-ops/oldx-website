import test from 'node:test';
import assert from 'node:assert/strict';
import {createStagingAnnouncements} from './announcements.mjs';

test('staging Admin announcements require reviewed recipient, owner confirmation and atomic audited publication',async()=>{
 const records=new Map(),audits=new Map(),historyReads=[];
 const people=new Map(['buyer','seller','provider'].map(uid=>[uid,{uid,active:true,announcementsAllowed:true,
  storeOwner:uid==='seller',serviceProvider:uid==='provider'}]));
 let failAudit=false;
 const repository={
  async transaction(work){
   const tx={records:new Map(records),audits:new Map(audits)};
   const result=await work(tx);
   for(const [key,value] of tx.records)records.set(key,value);
   for(const [key,value] of tx.audits)audits.set(key,value);
   return result;
  },
  readRecipient:(_,uid)=>people.get(uid),
  authorizeOwnerInTransaction:(_,uid)=>uid==='owner',
  readNotice:(tx,key)=>tx.records.get(key),
  writeNotice(tx,row){tx.records.set(row.id,row);return true;},
  appendAudit(tx,row){if(failAudit)return false;tx.audits.set(row.id,row);return true;},
  listHistory:()=>({items:[...records.values()],nextPosition:null}),
  auditHistoryRead:facts=>{historyReads.push(facts);return true;},
  listVisibleCandidates:(tx,{uid,scopes})=>({items:[...tx.records.values()].filter(row=>
   scopes.includes(row.audience)&&(row.audience!=='single'||row.recipient===uid)),nextPosition:null})
 };
 const projectId='oldx-staging';
 const config={enabled:true,env:{OLDX_BACKEND_ENV:'staging',OLDX_FIREBASE_PROJECT_ID:projectId},
  adminAuth:{app:{options:{projectId}},verifyIdToken:(uid,revoked)=>{assert.equal(revoked,true);return {uid};}},
  ownerUid:'owner',resolveActiveRole:()=> 'admin',pageTokenSecret:'secret'.repeat(8),repository};
 const off=createStagingAnnouncements(config),active=createStagingAnnouncements({...config,deliveryEnabled:true});
 const send=(handler,path,uid='owner',body)=>handler(new Request('https://staging.invalid'+path,{
  method:body===undefined?'GET':'POST',headers:{authorization:'Bearer '+uid,'content-type':'application/json'},
  ...(body===undefined?{}:{body:JSON.stringify(body)})
 }));
 const preview='/api/admin/notifications/preview',publish='/api/admin/notifications/publish';
 const history='/api/admin/notifications/history?pageSize=20',inbox='/api/v1/me/announcements?pageSize=20';
 const notice={audience:'single',recipient:'buyer',title:'Update',message:'માહિતી सूचना'};
 assert.equal((await send(off,publish,'owner',{})).status,503);
 assert.equal((await send(off,inbox,'buyer')).status,503);
 assert.equal((await send(active,preview,'ordinary',notice)).status,403);
 assert.equal((await send(active,preview,'owner',{...notice,recipient:'missing'})).status,403);
 const {data:proof}=await (await send(active,preview,'owner',notice)).json();
 const body={...proof,draft:notice};
 assert.equal((await send(active,publish,'owner',{...body,requestId:'different'})).status,400);
 assert.equal((await send(active,publish,'owner',{...body,draft:{...notice,message:'Changed'}})).status,400);
 failAudit=true;
 assert.equal((await send(active,publish,'owner',body)).status,503);
 assert.equal(records.size,0);
 failAudit=false;
 assert.equal((await send(active,publish,'owner',body)).status,200);
 assert.equal((await send(active,publish,'owner',body)).status,200);
 assert.equal(records.size,1);
 assert.equal(audits.size,1);
 for(const audience of ['all','stores','providers']){
  const draft={...notice,audience,recipient:null,title:audience};
  const {data}=await (await send(active,preview,'owner',draft)).json();
  assert.equal((await send(active,publish,'owner',{...data,draft})).status,200);
 }
 assert.equal((await send(active,history,'seller')).status,403);
 const listing=await (await send(active,history)).json();
 assert.equal(listing.data.items.length,4);
 assert.equal(historyReads.length,1);
 assert.equal(JSON.stringify(listing).includes('recipient'),false);
 for(const [uid,expected] of [['buyer',['Update','all']],['seller',['all','stores']],['provider',['all','providers']]]){
  const result=await (await send(active,inbox,uid)).json();
  assert.deepEqual(result.data.items.map(row=>row.title),expected);
 }
 people.get('buyer').privacyRestriction={state:'restricted'};
 assert.equal((await send(active,inbox,'buyer')).status,403);
});

test('announcement repository merges bounded partitions with a stable continuation and keeps targeted notices private',async()=>{
 const {createStagingAnnouncementRepository}=await import('./announcements.mjs');
 const {createAnnouncementTransport}=await import('../../features/marketplace/in-app-announcements.mjs');
 const records=new Map(),limits=[];
 function query(filters=[],field='position',after=null,limit=0){
  return {
   where:(key,op,value)=>query([...filters,{key,op,value}],field,after,limit),
   orderBy:key=>query(filters,key,after,limit),
   startAfter:value=>query(filters,field,value,limit),
   limit:value=>query(filters,field,after,value),
   get(){
    limits.push(limit);
    const result=[...records.values()].filter(row=>filters.every(({key,op,value})=>
     op==='>='?row[key]>=value:row[key]<=value)&&(!after||row[field]>after));
    result.sort((a,b)=>a[field]<b[field]?-1:1);
    return {docs:result.slice(0,limit).map(row=>({id:row.id,data:()=>row}))};
   },
   doc:id=>id
  };
 }
 const tx={get:source=>source.get(),create:(key,row)=>records.set(key,row)};
 const repo=createStagingAnnouncementRepository({enabled:true,collectionName:'reviewedAnnouncements',
  firestore:{projectId:'oldx-staging',databaseId:'(default)',collection:()=>query(),runTransaction:work=>work(tx)},
  readRecipient:()=>null,authorizeOwnerInTransaction:()=>true,stageAudit:()=>true,auditHistoryRead:()=>true});
 for(const [seq,audience,recipient] of [[1,'all',null],[2,'providers',null],[3,'single','buyer'],[4,'single','someone-else'],[5,'stores',null]]){
  const id=String(seq).repeat(64);
  assert.equal(repo.writeNotice(tx,{id,audience,recipient,title:'Notice '+seq,message:'Body',createdAtMillis:seq}),true);
 }
 const first=await repo.listVisibleCandidates(tx,{uid:'buyer',scopes:['all','single','stores'],pageSize:2});
 assert.deepEqual(first.items.map(row=>row.title),['Notice 5','Notice 3']);
 const second=await repo.listVisibleCandidates(tx,{uid:'buyer',scopes:['all','single','stores'],
  pageSize:2,cursorPosition:first.nextPosition});
 assert.deepEqual(second.items.map(row=>row.title),['Notice 1']);
 assert.equal(second.nextPosition,null);
 assert.deepEqual(limits,[3,3,3,3,3,3]);
 const transport=createAnnouncementTransport({fetchRequest:(url,options)=>{
  assert.equal(url,'/api/v1/me/announcements?pageSize=20&pageToken=signed.cursor');
  assert.equal(options.headers.Authorization,'Bearer fixture.token.only');
  assert.equal(options.redirect,'error');
  return Response.json({ok:true,data:{items:[]}});
 }});
 assert.equal((await transport('page',{pageToken:'signed.cursor'},{credential:'fixture.token.only'})).body.ok,true);
});
