'use strict';

// Unit tests for the firewall middleware itself (no database needed).

const test = require('node:test');
const assert = require('node:assert/strict');
const fw = require('../src/firewall');
const policies = require('../src/app/policies');

const { t, definePolicy, applyPolicy, scan, q, assertSafeQuery, escapeRegex, ReasonCodes: R } = fw;

function codeOf(fn) {
  try {
    fn();
  } catch (err) {
    if (err instanceof fw.FirewallError) return err.code;
    throw err;
  }
  return null;
}

function req(parts) {
  return { params: {}, query: {}, body: undefined, ...parts };
}

/* ---------------------------------------------------------------- Layer 1 */

test('layer 1: rejects operator keys at any depth', () => {
  assert.equal(codeOf(() => scan({ password: { $ne: null } })), R.DISALLOWED_OPERATOR);
  assert.equal(codeOf(() => scan({ a: [{ b: { $where: '1' } }] })), R.DISALLOWED_OPERATOR);
  assert.equal(codeOf(() => scan(JSON.parse('{"\\u0024gt": ""}'))), R.DISALLOWED_OPERATOR);
});

test('layer 1: rejects dotted keys, prototype keys and NUL bytes', () => {
  assert.equal(codeOf(() => scan({ 'profile.role': 'admin' })), R.DOTTED_KEY);
  assert.equal(codeOf(() => scan(JSON.parse('{"__proto__": {"role": "admin"}}'))), R.FORBIDDEN_KEY);
  assert.equal(codeOf(() => scan({ constructor: { prototype: {} } })), R.FORBIDDEN_KEY);
  assert.equal(codeOf(() => scan({ 'a\0b': 1 })), R.FORBIDDEN_KEY);
});

test('layer 1: enforces depth, width, array and string limits', () => {
  let deep = 'x';
  for (let i = 0; i < 10; i++) deep = { a: deep };
  assert.equal(codeOf(() => scan(deep)), R.MAX_DEPTH_EXCEEDED);
  assert.equal(codeOf(() => scan(Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`k${i}`, i])))), R.TOO_MANY_KEYS);
  assert.equal(codeOf(() => scan({ list: new Array(101).fill(1) })), R.ARRAY_TOO_LARGE);
  assert.equal(codeOf(() => scan({ s: 'x'.repeat(10_001) })), R.VALUE_TOO_LONG);
  assert.equal(codeOf(() => scan({ d: new Date() })), R.NON_PLAIN_OBJECT);
});

test('layer 1: accepts ordinary data, including "$" inside string values', () => {
  assert.equal(codeOf(() => scan({ email: 'a@b.co', bio: 'costs $5 {"$ne":1}', tags: ['x', 'y'], n: 3, ok: true, z: null })), null);
  assert.equal(codeOf(() => scan(undefined)), null);
});

test('layer 1: reports the path of the offending key', () => {
  try {
    scan({ filters: [{ price: { $gt: 1 } }] }, {}, 'body');
    assert.fail('expected rejection');
  } catch (err) {
    assert.equal(err.path, 'body.filters[0].price.$gt');
  }
});

/* ---------------------------------------------------------------- Layer 2 */

test('layer 2: login policy accepts valid credentials and normalizes email', () => {
  const out = applyPolicy(policies.login, req({ body: { email: ' Alice@Shop.TEST ', password: ' p w ' } }));
  assert.deepEqual({ ...out.body }, { email: 'alice@shop.test', password: ' p w ' });
  assert.ok(Object.isFrozen(out.body));
});

test('layer 2: login policy rejects operator objects, unknown fields, wrong types, query params', () => {
  const login = (body, query = {}) => codeOf(() => applyPolicy(policies.login, req({ body, query })));
  assert.equal(login({ email: 'a@b.co', password: { $ne: null } }), R.DISALLOWED_OPERATOR);
  assert.equal(login({ email: 'a@b.co', password: ['x'] }), R.INVALID_TYPE);
  assert.equal(login({ email: 'a@b.co', password: 'x', role: 'admin' }), R.UNEXPECTED_FIELD);
  assert.equal(login({ email: 'not-an-email', password: 'x' }), R.INVALID_VALUE);
  assert.equal(login({ email: 'a@b.co' }), R.MISSING_FIELD);
  assert.equal(login({ email: 'a@b.co', password: 'x' }, { debug: '1' }), R.UNEXPECTED_SOURCE);
});

test('layer 2: query-string numbers are coerced and range checked; defaults apply', () => {
  const ok = applyPolicy(policies.productSearch, req({ query: { page: '2', limit: '5', minPrice: '9.5', category: 'books' } }));
  assert.deepEqual({ ...ok.query }, { category: 'books', minPrice: 9.5, page: 2, limit: 5 });
  const defaults = applyPolicy(policies.productSearch, req({ query: {} }));
  assert.equal(defaults.query.page, 1);
  assert.equal(defaults.query.limit, 10);
  const search = (query) => codeOf(() => applyPolicy(policies.productSearch, req({ query })));
  assert.equal(search({ limit: '100000' }), R.INVALID_VALUE);
  assert.equal(search({ page: ['1', '2'] }), R.INVALID_TYPE);
  assert.equal(search({ page: '1e3' }), R.INVALID_TYPE);
  assert.equal(search({ sort: 'costPrice' }), R.INVALID_VALUE);
  assert.equal(search({ category: { $ne: 'x' } }), R.DISALLOWED_OPERATOR);
  assert.equal(search({ category: 'toys' }), R.INVALID_VALUE);
});

test('layer 2: nested objects are validated field by field', () => {
  const update = (body) => codeOf(() => applyPolicy(policies.profileUpdate, req({ body })));
  assert.equal(update({ address: { city: 'Boston', zip: '02115' } }), null);
  assert.equal(update({ address: { city: 'Boston', role: 'admin' } }), R.UNEXPECTED_FIELD);
  assert.equal(update({ address: 'Boston' }), R.INVALID_TYPE);
  assert.equal(update({ role: 'admin' }), R.UNEXPECTED_FIELD);
  assert.equal(update({ displayName: "x') || true || ('" }), R.INVALID_VALUE);
});

test('layer 2: JSON-encoded parameters are decoded and validated recursively', () => {
  const search = (filter) => applyPolicy(policies.adminUserSearch, req({ query: { filter } }));
  assert.deepEqual({ ...search('{"role":"user","active":true}').query.filter }, { role: 'user', active: true });
  assert.equal(codeOf(() => search('{"password":{"$regex":"^A"}}')), R.DISALLOWED_OPERATOR);
  assert.equal(codeOf(() => search('{"$where":"sleep(1000)"}')), R.DISALLOWED_OPERATOR);
  assert.equal(codeOf(() => search('{"email":"a@b.co"}')), R.UNEXPECTED_FIELD);
  assert.equal(codeOf(() => search('{"active":"true"}')), R.INVALID_TYPE); // no string coercion inside JSON
  assert.equal(codeOf(() => search('{not json')), R.MALFORMED_JSON);
});

test('layer 2: arrays enforce item types and size', () => {
  const p = definePolicy({ name: 'tags', body: { tags: t.array(t.string({ maxLength: 10 }), { maxItems: 3, unique: true }) } });
  assert.deepEqual([...applyPolicy(p, req({ body: { tags: ['a', 'b'] } })).body.tags], ['a', 'b']);
  assert.equal(codeOf(() => applyPolicy(p, req({ body: { tags: ['a', 'b', 'c', 'd'] } }))), R.ARRAY_TOO_LARGE);
  assert.equal(codeOf(() => applyPolicy(p, req({ body: { tags: ['a', { $gt: '' }] } }))), R.DISALLOWED_OPERATOR);
  assert.equal(codeOf(() => applyPolicy(p, req({ body: { tags: ['a', 1] } }))), R.INVALID_TYPE);
  assert.equal(codeOf(() => applyPolicy(p, req({ body: { tags: ['a', 'a'] } }))), R.INVALID_VALUE);
});

test('layer 2: policy definitions are checked at startup', () => {
  assert.throws(() => definePolicy({ body: {} }), /name/);
  assert.throws(() => definePolicy({ name: 'x', body: { a: 'string' } }), /no type/);
  assert.throws(() => definePolicy({ name: 'x', body: { $a: t.string() } }), /not allowed/);
  assert.throws(() => definePolicy({ name: 'x', headers: {} }), /unknown policy option/);
});

/* ---------------------------------------------------------------- Layer 3 */

test('layer 3: escapeRegex makes user text literal', () => {
  for (const text of ['.*', 'C++ Primer', '[Large]', '(', 'a|b', '^$', '\\d+', '(a+)+$']) {
    const re = new RegExp(escapeRegex(text));
    assert.ok(re.test(`xx${text}yy`), text);
    assert.equal(re.test('zzz'), false, text);
  }
});

test('layer 3: builders wrap values and refuse objects', () => {
  assert.deepEqual(q.filter({ email: 'a@b.co', role: undefined }), { email: { $eq: 'a@b.co' } });
  assert.deepEqual(q.contains('C++'), { $regex: 'C\\+\\+', $options: 'i' });
  assert.deepEqual(q.range({ min: 1 }), { $gte: 1 });
  assert.equal(q.range({}), undefined);
  assert.deepEqual(q.paginate(3, 500, { maxLimit: 50 }), { skip: 100, limit: 50 });
  assert.deepEqual(q.set({ bio: 'x', address: { city: 'B', zip: undefined } }), { $set: { bio: 'x', 'address.city': 'B' } });
  assert.equal(codeOf(() => q.eq({ $ne: null })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => q.in(['a', { $gt: '' }])), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => q.sort('costPrice', { name: { name: 1 } })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => q.filter({ $where: 'x' })), R.UNSAFE_QUERY);
});

test('layer 3: assertSafeQuery blocks dangerous operators and non-primitive leaves', () => {
  assert.doesNotThrow(() => assertSafeQuery({ a: { $eq: 1 }, $or: [{ b: { $in: [1, 2] } }, { c: { $regex: 'x', $options: 'i' } }] }));
  assert.equal(codeOf(() => assertSafeQuery({ $where: 'this.a == 1' })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => assertSafeQuery({ a: { $expr: {} } })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => assertSafeQuery({ a: { $function: {} } })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => assertSafeQuery({ a: { $regex: /x/ } })), R.UNSAFE_QUERY);
  assert.equal(codeOf(() => assertSafeQuery({ $set: { role: 'admin' } })), R.UNSAFE_QUERY); // updates must opt in
  assert.doesNotThrow(() => assertSafeQuery({ $set: { bio: 'x' } }, { allowUpdate: true }));
  assert.equal(codeOf(() => assertSafeQuery({ a: { $set: {} } }, { allowUpdate: true })), R.UNSAFE_QUERY);
});

/* ------------------------------------------------------------- middleware */

test('middleware: guard sets req.valid, rejects with 400 + reason code, and logs without values', () => {
  const logger = new fw.AuditLogger();
  const mw = fw.guard(policies.login, { logger });
  const res = { statusCode: 0, payload: null, status(c) { this.statusCode = c; return this; }, json(p) { this.payload = p; return this; } };
  const base = { method: 'POST', baseUrl: '/api', path: '/login', ip: '127.0.0.1', get: () => 'test-agent', params: {}, query: {} };

  let called = false;
  const good = { ...base, body: { email: 'a@b.co', password: 'secret' } };
  mw(good, res, () => { called = true; });
  assert.ok(called);
  assert.equal(good.valid.body.email, 'a@b.co');

  const bad = { ...base, body: { email: 'a@b.co', password: { $ne: 'TopSecretValue' } } };
  mw(bad, res, () => assert.fail('should not call next'));
  assert.equal(res.statusCode, 400);
  assert.equal(res.payload.code, R.DISALLOWED_OPERATOR);
  assert.equal(res.payload.path, 'body.password.$ne');
  const summary = logger.summary();
  assert.equal(summary.byCode.DISALLOWED_OPERATOR, 1);
  assert.ok(!JSON.stringify(summary).includes('TopSecretValue'), 'log must not contain raw values');
});
