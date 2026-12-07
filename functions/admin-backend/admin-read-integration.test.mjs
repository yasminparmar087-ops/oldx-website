import test from "node:test";
import assert from "node:assert/strict";
import { handleAdminRequest } from "./http-handler.mjs";
import { createAdminReadExecutor } from "./admin-read-executor.mjs";

class Timestamp {
  constructor(seconds, nanoseconds) { this.seconds = seconds; this.nanoseconds = nanoseconds; }
}
const documentIdField = { name: "__name__" };
function fixtureFirestore() {
  const calls = [];
  const allDocs = [
    { id: "u3", value: { displayName: "Three", status: "active", createdAt: { seconds: 3, nanoseconds: 0 } } },
    { id: "u2", value: { displayName: "Two", status: "active", createdAt: { seconds: 2, nanoseconds: 0 } } },
    { id: "u1", value: { displayName: "One", status: "active", createdAt: { seconds: 1, nanoseconds: 0 } } }
  ];
  return {
    calls,
    collection(name) {
      calls.push(["collection", name]);
      let after = null;
      let limit = 0;
      const query = {
        select(...fields) { calls.push(["select", ...fields]); return this; },
        orderBy(...args) { calls.push(["orderBy", ...args]); return this; },
        startAfter(timestamp, id) { after = { seconds: timestamp.seconds, nanoseconds: timestamp.nanoseconds, id }; calls.push(["startAfter", after]); return this; },
        limit(value) { limit = value; calls.push(["limit", value]); return this; },
        async get() {
          calls.push(["get"]);
          const start = after ? allDocs.findIndex(x => x.id === after.id) + 1 : 0;
          return { docs: allDocs.slice(start, start + limit).map(x => ({ id: x.id, data: () => x.value })) };
        }
      };
      return query;
    }
  };
}

test("Admin HTTP list flow signs next page and resumes with verified Firestore cursor", async () => {
  const firestore = fixtureFirestore();
  const executeOperation = createAdminReadExecutor({ firestore, Timestamp, documentIdField, enabledOperations: ["users.list"] });
  const secret = "integration-test-secret-with-more-than-32-bytes";
  const common = {
    operation: "users.list",
    allowedOperations: ["users.list"],
    verifyIdToken: async () => ({ uid: "synthetic-admin" }),
    resolveActiveRole: async () => "admin",
    executeOperation,
    pageTokenSecret: secret
  };

  const first = await handleAdminRequest({
    ...common,
    request: { method: "GET", headers: { authorization: "Bearer synthetic" }, query: { pageSize: "2" } }
  });
  assert.equal(first.status, 200);
  assert.deepEqual(first.body.data.items.map(item => item.id), ["u3", "u2"]);
  assert.equal(typeof first.body.data.nextPageToken, "string");
  assert.equal(JSON.stringify(first.body).includes("nextPosition"), false);

  const second = await handleAdminRequest({
    ...common,
    request: {
      method: "GET",
      headers: { authorization: "Bearer synthetic" },
      query: { pageSize: "2", pageToken: first.body.data.nextPageToken }
    }
  });
  assert.equal(second.status, 200);
  assert.deepEqual(second.body.data.items.map(item => item.id), ["u1"]);
  assert.equal(second.body.data.nextPageToken, null);
  assert.deepEqual(firestore.calls.find(call => call[0] === "startAfter"), [
    "startAfter", { seconds: 2, nanoseconds: 0, id: "u2" }
  ]);
});

test("Admin HTTP list flow rejects search and filters before any Firestore query", async () => {
  const firestore = fixtureFirestore();
  const executeOperation = createAdminReadExecutor({ firestore, Timestamp, documentIdField, enabledOperations: ["users.list"] });
  const common = {
    operation: "users.list",
    allowedOperations: ["users.list"],
    verifyIdToken: async () => ({ uid: "synthetic-admin" }),
    resolveActiveRole: async () => "admin",
    executeOperation
  };
  const result = await handleAdminRequest({
    ...common,
    request: { method: "GET", headers: { authorization: "Bearer synthetic" }, query: { q: "private search" } }
  });
  assert.equal(result.status, 400);
  assert.equal(result.body.error.code, "UNSUPPORTED_QUERY_FEATURE");
  assert.equal(firestore.calls.length, 0);
});


test("Admin read executor denies operations until explicitly enabled", async () => {
  const firestore = fixtureFirestore();
  const executeOperation = createAdminReadExecutor({ firestore, Timestamp, documentIdField });
  await assert.rejects(
    executeOperation({ operation: "users.list", query: { pageSize: 2 } }),
    /not enabled pending schema readiness/
  );
  assert.equal(firestore.calls.length, 0);
});

test('staging directory serves only enabled GETs with revoked-token checks and a minimized page', async () => {
 const {createStagingAdminDirectory}=await import('./staging-directory.mjs');
 const firestore=Object.assign(fixtureFirestore(),{projectId:'oldx-staging',databaseId:'(default)'});
 const verifications=[];
 let active=true;
 const config={enabled:true,
  env:{OLDX_BACKEND_ENV:'staging',OLDX_FIREBASE_PROJECT_ID:'oldx-staging'},
  firestore,Timestamp,documentIdField,enabledOperations:['users.list'],
  adminAuth:{app:{options:{projectId:'oldx-staging'}},async verifyIdToken(token,checkRevoked){
   verifications.push([token,checkRevoked]);
   if(token==='revoked')throw Error('revoked');
   return {uid:token,role:'admin'};
  }},
  resolveActiveRole:uid=>active&&uid==='admin'?'admin':null,
  pageTokenSecret:'local-test-secret-more-than-thirty-two-bytes'
 };
 assert.throws(()=>createStagingAdminDirectory({...config,firestore:{...firestore,databaseId:'other'}}),/ADMIN_DIRECTORY_CONFIG/);
 const serve=createStagingAdminDirectory(config);
 const get=(path,token='admin',method='GET')=>serve(new Request('https://staging.example'+path,
  {method,headers:{authorization:'Bearer '+token}}));
 assert.equal((await createStagingAdminDirectory()()).status,503);
 assert.equal((await get('/api/admin/products')).status,404);
 assert.equal((await get('/api/admin/users','admin','POST')).status,405);
 assert.equal((await get('/api/admin/users?pageSize=1&pageSize=2')).status,400);
 assert.equal((await get('/api/admin/users','revoked')).status,401);
 assert.equal((await get('/api/admin/users','ordinary')).status,403);
 assert.equal(firestore.calls.length,0);
 const first=await get('/api/admin/users?pageSize=2');
 assert.equal(first.status,200);
 assert.match(first.headers.get('cache-control'),/no-store/);
 const {data}=await first.json();
 assert.deepEqual(data.items,[{displayName:'Three',status:'active'},{displayName:'Two',status:'active'}]);
 const next='/api/admin/users?pageSize=2&pageToken='+encodeURIComponent(data.nextPageToken);
 assert.deepEqual((await (await get(next)).json()).data.items,[{displayName:'One',status:'active'}]);
 active=false;
 assert.equal((await get(next)).status,403);
 assert.ok(verifications.every(([,checkRevoked])=>checkRevoked===true));
});

test('Privacy V1 directory restricts reviewed Provider reads to the owner and audits before response',async()=>{
 const {createStagingAdminDirectory}=await import('./staging-directory.mjs');
 const firestore=Object.assign(fixtureFirestore(),{projectId:'oldx-staging',databaseId:'(default)'});
 const events=[];
 let audited=true;
 const route=createStagingAdminDirectory({enabled:true,env:{OLDX_BACKEND_ENV:'staging',OLDX_FIREBASE_PROJECT_ID:'oldx-staging'},
  firestore,Timestamp,documentIdField,enabledOperations:['providers.list'],
  adminAuth:{app:{options:{projectId:'oldx-staging'}},verifyIdToken:(token,revoked)=>revoked?{uid:token}:null},
  resolveActiveRole:()=> 'admin',pageTokenSecret:'synthetic-cursor-secret-with-more-than-32-bytes',
  privacyV1:{enabled:true,ownerUid:'owner',listReviewedProviders:()=>{
   events.push('read');return {items:[{displayName:'Public Provider',phone:'private'}],nextPosition:null};
  },auditDirectoryRead:scope=>{events.push(scope);return audited;}}});
 const get=(path,token,method='GET')=>route(new Request('https://staging.example'+path,
  {method,headers:{authorization:'Bearer '+token}}));
 assert.equal((await get('/api/admin/providers','ordinary')).status,403);
 assert.equal((await get('/api/admin/providers','owner','POST')).status,405);
 assert.equal((await get('/api/admin/users/case','owner')).status,404);
 assert.deepEqual(events,[]);
 assert.deepEqual((await (await get('/api/admin/providers','owner')).json()).data,
  {items:[{displayName:'Public Provider'}],nextPageToken:null});
 assert.deepEqual(events,['read',{actorUid:'owner',operation:'providers.list',rowCount:1}]);
 audited=false;
 assert.equal((await get('/api/admin/providers','owner')).status,500);
});
