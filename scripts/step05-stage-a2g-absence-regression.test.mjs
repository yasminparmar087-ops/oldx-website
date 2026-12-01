// Focused regression for the exact observed A2G Docker absence response.
// Source-only; does not access Docker, filesystem markers, or network.
import assert from 'node:assert/strict';
import test from 'node:test';
import {confirmedContainerAbsent} from './step05-four-role-candidate-support.mjs';

const id = '36d5c85fa8c80cbddb48b3b3b9b16b71cdbe6f2f347a922a240e4e200ae822cb';
const record = (stderr, options={}) => ({
  code: 1,
  stdout: '[]\n',
  stderr,
  timedOut: false,
  overflow: false,
  ...options
});
const observed = 'error: no such object: ' + id + '\n';

test('A2G accepts exact observed lowercase Docker no-such-object response', () => {
  assert.equal(confirmedContainerAbsent(record(observed), id), true);
});

test('A2G retains historical uppercase Docker absence compatibility', () => {
  assert.equal(confirmedContainerAbsent(record('Error: No such object: ' + id + '\n'), id), true);
  assert.equal(confirmedContainerAbsent(record('Error: No such container: ' + id + '\n'), id), true);
  assert.equal(confirmedContainerAbsent(record('Error response from daemon: No such container: ' + id + '\n'), id), true);
});

test('A2G never accepts absence for another full container ID', () => {
  assert.equal(confirmedContainerAbsent(record('error: no such object: ' + '0'.repeat(64) + '\n'), id), false);
});

test('A2G never accepts absent proof with code zero, timeout or output overflow', () => {
  for (const options of [{code:0}, {code:2}, {timedOut:true}, {overflow:true}])
    assert.equal(confirmedContainerAbsent(record(observed, options), id), false);
});

test('A2G rejects nonempty and malformed stdout', () => {
  for (const stdout of ['{}\n', '[{}]\n', 'unexpected\n'])
    assert.equal(confirmedContainerAbsent(record(observed, {stdout}), id), false);
});

test('A2G rejects extra stderr and alternative unapproved case variants', () => {
  for (const stderr of [observed + 'ignored\n', 'ERROR: NO SUCH OBJECT: ' + id + '\n', 'error: no such container: ' + id + '\n'])
    assert.equal(confirmedContainerAbsent(record(stderr), id), false);
});

test('A2G rejects missing or non-string command outputs', () => {
  for (const options of [{stdout:undefined}, {stderr:null}, {stdout:[]}, {stderr:{}}])
    assert.equal(confirmedContainerAbsent(record(observed, options), id), false);
});
