import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';

import { createFourRoleServer } from '../functions/staging-marketplace/four-role/server.mjs';

async function response(role, path, method = 'GET', remoteAddress = '192.0.2.1', runtime) {
  const server = createFourRoleServer({ role, runtime });
  const req = Object.assign(new EventEmitter(), { url: path, method, socket: { remoteAddress } });
  let result;
  const res = Object.assign(new EventEmitter(), {
    writeHead(status, headers) {
      result = { status, headers };
    },
    end(body) {
      result.body = body;
    },
  });
  await server.listeners('request')[0](req, res);
  return result;
}

for (const role of ['mediator', 'gateway', 'backend', 'reader']) {
  test(`${role} serves exact /health with the OFF health contract`, async () => {
    const result = await response(role, '/health');
    assert.equal(result.status, 200);
    assert.deepEqual(result.headers, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    assert.deepEqual(JSON.parse(result.body), { ok: true, role, state: 'OFF', productReady: false });
  });
}

test('legacy route is loopback only', async () => {
  for (const address of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
    assert.deepEqual(await response('gateway', '/healthz', 'GET', address),
      await response('gateway', '/health', 'GET', address));
  }
  assert.equal((await response('gateway', '/healthz')).status, 503);
});

test('query, trailing slash, wrong method and Product stay outside health routing', async () => {
  for (const [path, method] of [
    ['/health?probe=1', 'GET'], ['/health/', 'GET'], ['/health', 'POST'],
    ['/health', 'HEAD'], ['/api/products', 'POST'],
  ]) {
    assert.equal((await response('gateway', path, method)).status, 503);
  }
});

test('health preserves the existing bound signal without dispatching Product', async () => {
  const runtime = { ready: true, isBound: () => true, fetch: () => assert.fail('health dispatched') };
  const result = await response('gateway', '/health', 'GET', '192.0.2.1', runtime);
  assert.deepEqual(JSON.parse(result.body),
    { ok: true, role: 'gateway', state: 'BOUND', productReady: false });
});
