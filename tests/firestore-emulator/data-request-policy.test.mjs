import test from "node:test";
import assert from "node:assert/strict";
import {createAccountDataRequestHttp} from "../../scripts/account-data-request-http.mjs";
import {createIsolatedAccountDataRequestRepository} from "../../scripts/firebase-account-data-request-repository.mjs";
import {fakeFirestoreSdk} from "../integration/fake-firestore-sdk.mjs";
import {
  bindRequestOwner,
  validateDataRequest,
  transitionDataRequest,
  evaluateExportReadiness,
  canExposeExportReference,
  deletionCanComplete,
  isRequestRetryDuplicate,
} from "../../scripts/data-request-policy.mjs";

test("request owner is always derived from verified identity", () => {
  assert.deepEqual(bindRequestOwner("user_A"), { ok: true, uid: "user_A" });
  assert.equal(bindRequestOwner("user_A", "user_B").code, "FORBIDDEN");
  assert.equal(bindRequestOwner("", "user_A").code, "UNAUTHENTICATED");
});

test("only export or deletion requests with opaque idempotency keys are accepted", () => {
  const key = "synthetic_idempotency_001";
  assert.deepEqual(validateDataRequest({ type: "export", idempotencyKey: key }), {
    ok: true, type: "export", idempotencyKey: key,
  });
  for (const input of [
    null, {}, { type: "admin", idempotencyKey: key },
    { type: "deletion", idempotencyKey: "short" },
    { type: "export", idempotencyKey: key, uid: "victim" },
    { type: "export", idempotencyKey: key, requestedAt: "client-time" },
  ]) assert.equal(validateDataRequest(input).ok, false);
});

test("request lifecycle permits only explicit safe transitions", () => {
  assert.deepEqual(transitionDataRequest("received", "processing"), {
    ok: true, state: "processing",
  });
  assert.equal(transitionDataRequest("completed", "processing").code, "INVALID_TRANSITION");
  assert.equal(transitionDataRequest("unknown", "completed").ok, false);
});

test("export is not ready until all privacy and completeness gates pass", () => {
  const base = {
    ownerMatches: true, allPagesComplete: true, privateMediaResolved: true,
    sharedDataRedacted: true, retentionReviewed: true, expiresAt: 2000, now: 1000,
  };
  assert.deepEqual(evaluateExportReadiness(base), { ok: true });
  for (const key of ["ownerMatches", "allPagesComplete", "privateMediaResolved",
    "sharedDataRedacted", "retentionReviewed"]) {
    assert.equal(evaluateExportReadiness({ ...base, [key]: false }).code, "EXPORT_NOT_READY");
  }
  assert.equal(evaluateExportReadiness({ ...base, expiresAt: 1000 }).ok, false);
});

test("export reference is private, owner-bound, completed, and unexpired", () => {
  const base = { ownerMatches: true, status: "completed", expiresAt: 3000,
    now: 2000, reference: "opaque-reference-123456" };
  assert.equal(canExposeExportReference(base), true);
  assert.equal(canExposeExportReference({ ...base, ownerMatches: false }), false);
  assert.equal(canExposeExportReference({ ...base, status: "processing" }), false);
  assert.equal(canExposeExportReference({ ...base, expiresAt: 2000 }), false);
  assert.equal(canExposeExportReference({ ...base, reference: "tiny" }), false);
});

test("deletion cannot complete with unresolved shared data or external media", () => {
  const base = {
    mandatorySteps: ["userData", "ownedListings", "chatPrivacy", "mediaScan"],
    completedSteps: ["userData", "ownedListings", "chatPrivacy", "mediaScan"],
    unresolvedSharedData: false, externalMediaPending: false,
    retentionExceptionReviewed: true,
  };
  assert.equal(deletionCanComplete(base).canComplete, true);
  assert.equal(deletionCanComplete({ ...base, unresolvedSharedData: true }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, externalMediaPending: true }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, retentionExceptionReviewed: false }).canComplete, false);
  assert.equal(deletionCanComplete({ ...base, completedSteps: ["userData"] }).canComplete, false);
});

test("duplicate request retries are detected without storing raw request keys", () => {
  assert.equal(isRequestRetryDuplicate("hash_A", "hash_A"), true);
  assert.equal(isRequestRetryDuplicate("hash_A", "hash_B"), false);
  assert.equal(isRequestRetryDuplicate("", ""), false);
});

test("account data intake requires verified fresh credentials and persists one owner-scoped request", async () => {
  const fixture=fakeFirestoreSdk(),schema={requests:'testOldxDataRequests',active:'testOldxDataActive',audits:'testOldxDataAudits'};
  let fresh=false,rateAllowed=true,loseCommit=false;
  const sdk={...fixture.sdk,async runTransaction(...args){
    const before=fixture.commits,result=await fixture.sdk.runTransaction(...args);
    if(loseCommit&&fixture.commits>before){loseCommit=false;throw new Error('Lost response');}
    return result;
  }};
  const config={
    verifyFirebaseToken:(token,{checkRevoked})=>{
      assert.equal(checkRevoked,true);
      const uid=token.split('.')[0];
      return ['owner','other'].includes(uid)?{uid,authTime:100}:null;
    },
    verifyStepUp:({identity})=>fresh&&identity.authTime===100,
    consumeRateLimit:()=>({allowed:rateAllowed}),
    createRepository:context=>createIsolatedAccountDataRequestRepository({...context,enabled:true,
      firestore:fixture.db,sdk,schema,cursorKey:new Uint8Array(32).fill(8),policyVersion:'v1'}),
  };
  const http=createAccountDataRequestHttp({...config,enabled:true});
  const headers=uid=>({authorization:'Bearer '+uid+'.fixture.token','content-type':'application/json'});
  const submit=(uid,type,idempotencyKey,extra={})=>http.handle('create',{
    method:'POST',headers:headers(uid),body:JSON.stringify({type,idempotencyKey,...extra})
  });
  const get=(uid,requestId)=>http.handle('get',{method:'GET',headers:headers(uid),query:''},{requestId});
  const list=(uid,query)=>http.handle('list',{method:'GET',headers:headers(uid),query});
  const key='synthetic_delete_request';
  assert.equal((await createAccountDataRequestHttp(config).handle('create',{})).status,503);
  assert.equal((await submit('owner','deletion',key)).body.error.code,'STEP_UP_REQUIRED');
  fresh=true;
  assert.equal((await submit('revoked','deletion',key)).status,401);
  assert.equal((await submit('owner','deletion',key,{uid:'other'})).status,400);
  rateAllowed=false;assert.equal((await submit('owner','deletion',key)).status,429);rateAllowed=true;
  assert.equal(fixture.commits,0);
  loseCommit=true;
  const uncertain=await submit('owner','deletion',key);
  assert.equal(uncertain.body.error.code,'OUTCOME_UNKNOWN');
  assert.equal(uncertain.body.retrySameRequest,true);
  const [a,b]=await Promise.all([submit('owner','deletion',key),submit('owner','deletion',key)]);
  assert.equal(a.status,202);assert.deepEqual(a.body,b.body);assert.equal(fixture.commits,1);
  const {requestId}=a.body.request;
  assert.deepEqual(a.body.request,{requestId,type:'deletion',status:'received'});
  assert.equal((await submit('owner','deletion','another_deletion_key')).body.error.code,'REQUEST_PENDING');
  assert.equal((await submit('owner','export',key)).body.error.code,'IDEMPOTENCY_CONFLICT');
  assert.equal((await get('other',requestId)).status,404);
  fixture.seed(schema.requests,requestId,{...fixture.get(schema.requests,requestId),resultRef:'private/path',failureCode:'private'});
  const owned=await get('owner',requestId);
  assert.deepEqual(owned.body,a.body);
  assert.equal(owned.headers['Cache-Control'],'private, no-store');
  const sameKeyOther=await submit('other','deletion',key);
  assert.notEqual(sameKeyOther.body.request.requestId,requestId);
  const exportKey='synthetic_export_request';
  fixture.failCommit=true;
  const failed=await submit('owner','export',exportKey);
  assert.equal(failed.body.error.code,'OUTCOME_UNKNOWN');
  fixture.failCommit=false;
  assert.equal((await submit('owner','export',exportKey)).status,202);
  assert.equal([...fixture.snapshot().keys()].filter(path=>path.startsWith(schema.audits+'/')).length,3);
  assert.doesNotMatch(JSON.stringify([...fixture.snapshot().values()]),/synthetic_delete_request|synthetic_export_request/);
  const first=await list('owner','pageSize=1');
  assert.equal(first.body.items.length,1);
  const next=first.body.nextCursor;
  assert.ok(next);
  const second=await list('owner','pageSize=1&cursor='+encodeURIComponent(next));
  assert.notEqual(second.body.items[0].requestId,first.body.items[0].requestId);
  assert.equal((await list('other','pageSize=1&cursor='+encodeURIComponent(next))).body.error.code,'CURSOR_INVALID');
  assert.equal((await list('owner','pageSize=2&cursor='+encodeURIComponent(next))).body.error.code,'CURSOR_INVALID');
  assert.equal((await list('owner','uid=other')).status,400);
});
