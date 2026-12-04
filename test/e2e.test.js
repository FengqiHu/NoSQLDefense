'use strict';

// End-to-end: runs the whole attack and legitimate-request corpus against
// all four configurations over HTTP with a real MongoDB.

const test = require('node:test');
const assert = require('node:assert/strict');
const { startAll } = require('../src/server');
const { ATTACKS, LEGIT } = require('../src/eval/corpus');
const { runCase } = require('../src/eval/harness');
const { MODES } = require('../src/app/createApp');

let lab;
const results = {};

test.before(async () => {
  lab = await startAll({ port: 0, dbPrefix: 'nosqlfw_test', quiet: true });
  for (const mode of MODES) {
    results[mode] = {};
    for (const c of [...ATTACKS, ...LEGIT]) {
      results[mode][c.id] = await runCase(`${lab.baseUrl}/${mode}`, c, { reseed: lab.contexts[mode].reseed });
    }
  }
});

test.after(async () => {
  if (!lab) return;
  for (const mode of MODES) await lab.contexts[mode].conn.dropDatabase();
  await lab.close();
});

test('harness sanity: every attack works against the vulnerable baseline', () => {
  const missed = ATTACKS.filter((a) => results.vulnerable[a.id].outcome !== 'EXPLOITED').map((a) => a.id);
  assert.deepEqual(missed, [], 'attacks that the oracle did not confirm on the baseline');
});

test('firewall defends against every attack', () => {
  const failed = ATTACKS.filter((a) => !results.firewall[a.id].defended).map((a) => `${a.id}:${results.firewall[a.id].outcome}`);
  assert.deepEqual(failed, []);
});

test('firewall accepts every legitimate request (no false positives)', () => {
  const failed = LEGIT.filter((c) => !results.firewall[c.id].pass).map((c) => `${c.id}:${results.firewall[c.id].response.status}`);
  assert.deepEqual(failed, []);
});

test('firewall rejections carry reason codes and are logged', () => {
  const rejected = ATTACKS.filter((a) => results.firewall[a.id].outcome === 'BLOCKED');
  assert.ok(rejected.length > 0);
  for (const a of rejected) {
    assert.equal(results.firewall[a.id].response.body.error, 'REQUEST_REJECTED', a.id);
    assert.match(results.firewall[a.id].response.body.code, /^[A-Z_]+$/, a.id);
  }
  assert.ok(lab.contexts.firewall.logger.summary().total >= rejected.length);
});

test('weaker configurations each leave attacks open (comparison is meaningful)', () => {
  for (const mode of ['blacklist', 'schema']) {
    const open = ATTACKS.filter((a) => results[mode][a.id].outcome === 'EXPLOITED');
    assert.ok(open.length > 0, `${mode} should not stop everything`);
  }
});
