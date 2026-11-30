import assert from 'node:assert/strict';
import {mkdtemp, readFile, readdir, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {A2CSession, privateStore} from './step05-stage-a2c-session.mjs';
import {verifySessionPolicy} from './step05-four-role-candidate-support.mjs';
import {CLEANUP_TARGET, NODE_ARGS, verifyStoppedCleanupTarget} from './step05-stage-a2f-control.mjs';

const id = 'a'.repeat(64);
const image = 'sha256:' + 'b'.repeat(64);
const attempt = 'c'.repeat(24);
const revision = 'd'.repeat(40);
const startError = 'failed to initialize logging driver: compression cannot be enabled when max file count is 1';
const result = (stdout = '', stderr = '', code = 0) => ({stdout, stderr, code, timedOut: false, overflow: false});
const unavailable = () => result('', 'logger was not initialized', 1);
const stopped = {Status: 'created', Running: false, Paused: false, Restarting: false, Dead: false, ExitCode: 128, OOMKilled: false};
const nodeReport = {schema: 'oldx.a2c.node.v1', node: '24.22.3', uid: 65532, gid: 65532};
const sourceReport = {
  schema: 'oldx.image-import-gate.v2', role: 'gateway', stage: 'COMPLETE', node: {major: 24, minor: 22, patch: 3},
  code: 'PASS', passed: true, sourceImports: 84, packageImports: 0, productionPackages: 0, failures: [], dependencyFailures: [],
};
const offReport = {role: 'mediator', health: 200, product: 503, state: 'OFF', uid: 65532, node: 24};

function inspection({scope, source = revision, role, name, mount}) {
  return {
    Id: id, Image: image, Name: '/' + name,
    Config: {
      User: '65532:65532', Env: ['OLDX_H2AH_ENABLED=false'], Entrypoint: ['/nodejs/bin/node'], Cmd: [...NODE_ARGS],
      Labels: {'oldx.repair.attempt': attempt, 'oldx.repair.role': role, 'oldx.a2c.scope': scope, 'oldx.a2c.source': source},
    },
    HostConfig: {
      NetworkMode: 'none', ReadonlyRootfs: true, PortBindings: {}, PidsLimit: 128, Memory: 805306368,
      MemorySwap: 805306368, NanoCpus: 1000000000, CapDrop: ['ALL'], SecurityOpt: ['no-new-privileges'],
      RestartPolicy: {Name: 'no'}, LogConfig: {Type: 'local', Config: {'max-size': '1m', 'max-file': '1', compress: 'false'}},
      Binds: mount ? [mount + ':/app:ro'] : null,
    },
    Mounts: mount ? [{Type: 'bind', Source: mount, Destination: '/app', RW: false}] : [],
    State: {...stopped},
  };
}

async function exercise(t, {
  kind = 'node', start = result('', startError, 1), logs, changeAfterStart, failSave, create = result(id),
  removal = result(id), absence = result('[]', 'Error: No such container: ' + id, 1), probe = offReport,
} = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'oldx-start-repair-'));
  t.after(() => rm(directory, {recursive: true, force: true}));
  const evidence = join(directory, 'evidence');
  const persist = await privateStore(evidence);
  const commands = [], ordered = [];
  const role = {node: 'base-runtime', source: 'gateway', runtime: 'mediator'}[kind];
  const mount = kind === 'source' ? directory : undefined;
  const defaults = {node: nodeReport, source: sourceReport, runtime: {}}[kind];
  let state, removed = false;
  const session = new A2CSession({
    directory, attempt, revision, profile: kind === 'source' ? 'A2C' : 'A2F',
    save: async (name, value, exclusive) => {
      if (failSave === 'START' && name.endsWith('-START')) throw Error('synthetic START receipt persistence failure');
      if (failSave === 'primary' && name === role + '-runtime' && value.primaryFailure) throw Error('synthetic persistence failure');
      await persist(name, value, exclusive);
      if (name.endsWith('-START') || (name === role + '-runtime' && value.primaryFailure)) {
        ordered.push({name, value: structuredClone(value)});
      }
    },
    command: async args => {
      commands.push(args);
      const [verb, target] = args;
      switch (verb) {
        case 'create':
          state = inspection({scope: session.scope, role, name: args[args.indexOf('--name') + 1], mount});
          return create;
        case 'inspect': return removed ? absence : result(JSON.stringify([state]));
        case 'start':
          if (start.code === 0) {
            state.State = {...stopped, Status: kind === 'runtime' ? 'running' : 'exited', Running: kind === 'runtime', ExitCode: 0};
          }
          changeAfterStart?.(state);
          return start;
        case 'wait': return result('0');
        case 'exec': return result(JSON.stringify(probe));
        case 'logs':
          ordered.push({name: 'logs'});
          return logs ?? (start.code === 0 ? result(JSON.stringify(defaults)) : unavailable());
        case 'stop':
          state.State = {...stopped, Status: 'exited', ExitCode: 0};
          return result(id);
        case 'rm':
          ordered.push({name: 'rm'});
          assert.equal(target, id);
          removed = true;
          return removal;
        default: assert.fail('Unexpected synthetic Docker verb ' + verb);
      }
    },
  });
  const receipt = await session.container({
    key: role, role, image, kind, mount, nodePath: '/nodejs/bin/node', args: NODE_ARGS,
    node: {major: 24, minor: 22, patch: 3}, files: 84,
  });
  return {receipt, commands, ordered, evidence};
}

for (const kind of ['node', 'source', 'runtime']) {
  test(kind + ' create pins compression off and still passes its normal verification', async t => {
    const {receipt, commands} = await exercise(t, {kind, start: result(id)});
    const create = commands[0];
    assert.ok(create.includes('--log-driver=local'));
    assert.deepEqual(create.flatMap((value, index) => value === '--log-opt' ? [create[index + 1]] : []),
      ['max-size=1m', 'max-file=1', 'compress=false']);
    assert.equal(receipt.status, 'PASS');
    assert.equal(receipt.cleanup, 'REMOVED');
    assert.ok(kind === 'runtime' ? receipt.probe : receipt.result);
  });
}

for (const [name, mutate] of [
  ['missing compress', c => delete c.compress], ['compress true', c => { c.compress = 'true'; }],
  ['boolean false', c => { c.compress = false; }], ['extra option', c => { c.mode = 'blocking'; }],
  ['missing size', c => delete c['max-size']], ['missing count', c => delete c['max-file']],
]) {
  test('new logging policy rejects ' + name, () => {
    const state = inspection({scope: 'test', role: 'base-runtime', name: 'test'});
    mutate(state.HostConfig.LogConfig.Config);
    assert.throws(() => verifySessionPolicy(state, {scope: 'test', source: revision}), {code: 'A2C_CONTAINER_POLICY_DRIFT'});
  });
}

test('fixed historical A2E caller accepts its exact original logging shape only', () => {
  const target = CLEANUP_TARGET;
  const state = inspection({scope: target.scope, source: target.sourceRevision, role: target.role, name: target.name.slice(1)});
  state.Id = target.containerId;
  state.Image = target.image;
  state.State.ExitCode = 0;
  state.Config.Labels['oldx.repair.attempt'] = target.attempt;
  delete state.HostConfig.LogConfig.Config.compress;
  assert.equal(verifyStoppedCleanupTarget(state), state);
  state.HostConfig.LogConfig.Config.compress = 'false';
  assert.throws(() => verifyStoppedCleanupTarget(state), {code: 'A2C_CONTAINER_POLICY_DRIFT'});
});

test('exact START failure is durable before logs and removal, and remains failed after cleanup', async t => {
  const {receipt, commands, ordered, evidence} = await exercise(t);
  assert.equal(receipt.primaryFailure, 'A2C_BASE_RUNTIME_START_EXIT_NONZERO');
  assert.equal(receipt.diagnosticFailure, 'A2C_DIAGNOSTIC_LOGS_INCOMPLETE');
  assert.equal(receipt.status, 'FAILED');
  assert.equal(receipt.cleanup, 'REMOVED');
  assert.deepEqual(commands.slice(-2), [['rm', id], ['inspect', id]]);
  assert.ok(!commands.some(([verb]) => ['stop', 'wait', 'exec'].includes(verb)));
  assert.deepEqual(ordered.slice(1, 4).map(x => x.name), ['base-runtime-runtime', 'logs', 'base-runtime-runtime']);
  assert.equal(ordered[1].value.primaryFailure, receipt.primaryFailure);
  assert.equal(ordered[3].value.diagnosticFailure, receipt.diagnosticFailure);
  const startFile = (await readdir(evidence)).find(name => name.endsWith('-START.json'));
  assert.equal(JSON.parse(await readFile(join(evidence, startFile), 'utf8')).stderr, startError);
});

for (const [name, mutate] of [
  ['wrong ID', s => { s.Id = 'f'.repeat(64); }], ['wrong image', s => { s.Image = 'sha256:' + 'f'.repeat(64); }],
  ['foreign owner', s => { s.Config.Labels['oldx.repair.attempt'] = 'foreign'; }],
  ['wrong command', s => { s.Config.Cmd = ['unexpected']; }], ['logging drift', s => { delete s.HostConfig.LogConfig.Config.compress; }],
  ...['Running', 'Paused', 'Restarting', 'Dead', 'OOMKilled'].map(key => [key, s => { s.State[key] = true; }]),
  ['unknown status', s => { delete s.State.Status; }], ['unknown exit', s => { s.State.ExitCode = null; }],
]) {
  test('failed START cannot remove a container with ' + name, async t => {
    const {receipt, commands} = await exercise(t, {changeAfterStart: mutate});
    assert.equal(receipt.primaryFailure, 'A2C_BASE_RUNTIME_START_EXIT_NONZERO');
    assert.equal(receipt.cleanup, 'UNKNOWN');
    assert.ok(!commands.some(([verb]) => ['stop', 'rm'].includes(verb)));
  });
}

test('unacknowledged create ID cannot be adopted for removal', async t => {
  const {receipt, commands} = await exercise(t, {create: result('malformed')});
  assert.equal(receipt.cleanupFailure, 'A2C_CLEANUP_CREATE_ID_UNVERIFIED');
  assert.ok(!commands.some(([verb]) => ['start', 'rm'].includes(verb)));
});

test('failed primary receipt write blocks diagnostics and mutation', async t => {
  const {receipt, commands} = await exercise(t, {failSave: 'primary'});
  assert.equal(receipt.primaryFailure, 'A2C_BASE_RUNTIME_START_EXIT_NONZERO');
  assert.equal(receipt.cleanup, 'UNKNOWN');
  assert.ok(!commands.some(([verb]) => ['logs', 'stop', 'rm'].includes(verb)));
});

test('failed raw START receipt write blocks diagnostics and mutation', async t => {
  const {receipt, commands} = await exercise(t, {failSave: 'START'});
  assert.equal(receipt.status, 'FAILED');
  assert.equal(receipt.cleanup, 'UNKNOWN');
  assert.ok(!commands.some(([verb]) => ['logs', 'stop', 'rm'].includes(verb)));
});

for (const [name, options, code] of [
  ['wrong removal acknowledgment', {removal: result('short-id')}, 'A2C_REMOVE_ACK_UNKNOWN'],
  ['matching ID with incomplete acknowledgment', {removal: {...result(id), overflow: true}}, 'A2C_SUBPROCESS_INCOMPLETE'],
  ['absence for another container', {absence: result('[]', 'Error: No such container: other', 1)}, 'A2C_REMOVAL_ABSENCE_UNVERIFIED'],
  ['generic daemon error', {absence: result('', 'daemon unavailable', 1)}, 'A2C_REMOVAL_ABSENCE_UNVERIFIED'],
]) {
  test(name + ' cannot certify failed START cleanup', async t => {
    const {receipt} = await exercise(t, options);
    assert.equal(receipt.cleanupFailure, code);
    assert.equal(receipt.cleanup, 'UNKNOWN');
    assert.equal(receipt.primaryFailure, 'A2C_BASE_RUNTIME_START_EXIT_NONZERO');
  });
}

for (const kind of ['node', 'source', 'runtime']) {
  test(kind + ' cannot pass with unavailable logs after successful START', async t => {
    const {receipt} = await exercise(t, {kind, start: result(id), logs: unavailable()});
    assert.equal(receipt.status, 'FAILED');
    assert.equal(receipt.diagnosticFailure, 'A2C_DIAGNOSTIC_LOGS_INCOMPLETE');
  });
}

for (const kind of ['node', 'source']) {
  test(kind + ' cannot pass with bounded but malformed structured logs', async t => {
    const {receipt} = await exercise(t, {kind, start: result(id), logs: result('invalid JSON')});
    assert.equal(receipt.status, 'FAILED');
    assert.equal(receipt.cleanup, 'REMOVED');
    assert.ok(receipt.primaryFailure);
  });
}

test('candidate runtime cannot pass with the wrong OFF response after successful START', async t => {
  const {receipt} = await exercise(t, {kind: 'runtime', start: result(id), probe: {...offReport, product: 200}});
  assert.equal(receipt.primaryFailure, 'A2C_OFF_CONTRACT');
  assert.equal(receipt.status, 'FAILED');
  assert.equal(receipt.cleanup, 'REMOVED');
});
