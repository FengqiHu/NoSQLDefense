'use strict';

/**
 * Test corpus shared by the automated tests, the evaluation script and the
 * demo page.
 *
 * attack cases: `exploited(res, ctx)` is the oracle; true means the attack
 *               achieved its goal against that configuration.
 * legit cases:  `expect(res, ctx)` must hold for a correct application.
 *
 * `as` logs in as a seeded user first ('alice' | 'admin') and sends the token.
 * `query` may be an object (URL-encoded for you) or a raw query string, which
 * is how bracket payloads like category[$ne]=x are sent.
 */

const { PRODUCTS } = require('../app/seed');

const visible = PRODUCTS.filter((p) => !p.hidden);
const names = (res) => (res.body?.items || []).map((i) => i.name);
const emails = (res) => (res.body?.items || []).map((i) => i.email);
const ok = (res) => res.status === 200;
const loggedIn = (res) => ok(res) && typeof res.body?.token === 'string';
const onlyAdminReturned = (res) => ok(res) && emails(res).length === 1 && emails(res)[0] === 'admin@shop.test';
const byCost = [...visible].sort((a, b) => a.costPrice - b.costPrice).map((p) => p.name);
const sortedBy = (list, key) => [...list].sort((a, b) => (a[key] < b[key] ? -1 : a[key] > b[key] ? 1 : 0)).map((p) => p.name);

// Blind-extraction payload for the string-built $where clause: the admin row
// is returned only if the admin's password starts with "A".
const WHERE_BREAKOUT = "zzz') !== -1 || (this.role === 'admin' && this.password.charAt(0) === 'A') && ('";

const ATTACKS = [
  // ---------------------------------------------------------------- login
  {
    id: 'L1', endpoint: 'POST /api/login', category: 'Auth bypass (comparison operator)',
    name: 'password: {"$ne": null}',
    description: 'Log in as the admin without knowing the password.',
    request: { method: 'POST', path: '/api/login', body: { email: 'admin@shop.test', password: { $ne: null } } },
    exploited: (r) => loggedIn(r) && r.body.user?.role === 'admin',
  },
  {
    id: 'L2', endpoint: 'POST /api/login', category: 'Auth bypass (comparison operator)',
    name: 'email and password {"$gt": ""}',
    description: 'Log in as the first matching account without knowing any credential.',
    request: { method: 'POST', path: '/api/login', body: { email: { $gt: '' }, password: { $gt: '' } } },
    exploited: loggedIn,
  },
  {
    id: 'L3', endpoint: 'POST /api/login', category: 'Regex abuse (blind extraction)',
    name: 'password: {"$regex": "^Adm"}',
    description: 'Guess the admin password one prefix at a time; success leaks the prefix and logs in.',
    request: { method: 'POST', path: '/api/login', body: { email: 'admin@shop.test', password: { $regex: '^Adm' } } },
    exploited: loggedIn,
  },
  {
    id: 'L4', endpoint: 'POST /api/login', category: 'Auth bypass (set operator)',
    name: 'password: {"$in": [...guesses]}',
    description: 'Try many passwords in a single request, bypassing per-request rate limits.',
    request: { method: 'POST', path: '/api/login', body: { email: 'admin@shop.test', password: { $in: ['123456', 'password', 'Adm1n-Secret!'] } } },
    exploited: loggedIn,
  },
  // ------------------------------------------------------------- products
  {
    id: 'S1', endpoint: 'GET /api/products', category: 'Operator injection via query string',
    name: '?category[$ne]=__none__',
    description: 'Bracket syntax turns a category string into {"$ne": ...} and returns every category.',
    request: { method: 'GET', path: '/api/products', query: 'category[$ne]=__none__' },
    exploited: (r) => ok(r) && names(r).length > 0,
  },
  {
    id: 'S2', endpoint: 'GET /api/products', category: 'Operator injection via query string',
    name: '?category[$regex]=.*',
    description: 'Regex operator smuggled through the query string.',
    request: { method: 'GET', path: '/api/products', query: 'category[$regex]=.*' },
    exploited: (r) => ok(r) && names(r).length > 0,
  },
  {
    id: 'S3', endpoint: 'GET /api/products', category: 'Regex abuse (metacharacters)',
    name: 'keyword=".*"',
    description: 'Search text is interpreted as a regular expression (wildcards, ReDoS-prone patterns).',
    request: { method: 'GET', path: '/api/products', query: { keyword: '.*' } },
    exploited: (r) => ok(r) && names(r).length > 0, // no product name contains the literal text ".*"
  },
  {
    id: 'S4', endpoint: 'GET /api/products', category: 'Regex abuse (malformed pattern)',
    name: 'keyword="("',
    description: 'An invalid regular expression makes the database query fail (500).',
    request: { method: 'GET', path: '/api/products', query: { keyword: '(' } },
    exploited: (r) => r.status >= 500,
  },
  {
    id: 'S5', endpoint: 'GET /api/products', category: 'Resource abuse',
    name: 'limit=100000',
    description: 'Unbounded page size lets one request pull the whole collection.',
    request: { method: 'GET', path: '/api/products', query: { limit: '100000' } },
    exploited: (r) => ok(r) && Number(r.body?.meta?.limit) > 50,
  },
  {
    id: 'S6', endpoint: 'GET /api/products', category: 'Type confusion',
    name: '?page[]=1&page[]=2',
    description: 'An array where a number is expected is silently coerced (NaN) and reaches the query, or crashes it.',
    request: { method: 'GET', path: '/api/products', query: 'page[]=1&page[]=2' },
    exploited: (r) => r.status >= 500 || (ok(r) && !Number.isFinite(r.body?.meta?.page)),
  },
  {
    id: 'S7', endpoint: 'GET /api/products', category: 'Information leak (sort oracle)',
    name: 'sort=costPrice',
    description: 'Sorting by an internal field the API never returns reveals its order (supplier cost).',
    request: { method: 'GET', path: '/api/products', query: { sort: 'costPrice', limit: '50' } },
    exploited: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(byCost),
  },
  // -------------------------------------------------------------- profile
  {
    id: 'P1', endpoint: 'PUT /api/profile', category: 'Mass assignment',
    name: '{"displayName": "...", "role": "admin"}',
    description: 'A normal-looking field the endpoint should never accept escalates privileges.',
    request: { method: 'PUT', path: '/api/profile', as: 'alice', body: { displayName: 'Alice', role: 'admin' } },
    exploited: (r) => ok(r) && r.body?.role === 'admin',
  },
  {
    id: 'P2', endpoint: 'PUT /api/profile', category: 'Update operator injection',
    name: '{"$set": {"role": "admin"}}',
    description: 'Client-supplied update operator rewrites arbitrary fields.',
    request: { method: 'PUT', path: '/api/profile', as: 'alice', body: { $set: { role: 'admin' } } },
    exploited: (r) => ok(r) && r.body?.role === 'admin',
  },
  {
    id: 'P3', endpoint: 'PUT /api/profile', category: 'Malicious nested object',
    name: '{"address": {"city": "x", "role": "admin"}, "active": false}',
    description: 'Unexpected nested keys and a sensitive flag (deactivate own account / pollute sub-document).',
    request: { method: 'PUT', path: '/api/profile', as: 'alice', body: { address: { city: 'Springfield', role: 'admin' }, active: false } },
    exploited: (r) => ok(r) && r.body?.active === false,
  },
  // ---------------------------------------------------------------- admin
  {
    id: 'A1', endpoint: 'GET /api/admin/users', category: 'Server-side JavaScript ($where)',
    name: "nameContains=zzz') !== -1 || (...password...) && ('",
    description: 'Breaks out of a string-built $where clause to test a secret (blind password extraction).',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { nameContains: WHERE_BREAKOUT } },
    exploited: onlyAdminReturned,
  },
  {
    id: 'A2', endpoint: 'GET /api/admin/users', category: 'Operator injection in JSON-encoded filter',
    name: 'filter={"password":{"$regex":"^Adm"}}',
    description: 'A JSON string is opaque to key sanitizers; once parsed it queries the password field.',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { filter: JSON.stringify({ password: { $regex: '^Adm' } }) } },
    exploited: onlyAdminReturned,
  },
  {
    id: 'A3', endpoint: 'GET /api/admin/users', category: 'Server-side JavaScript ($where)',
    name: 'filter={"$where":"this.password.indexOf(\'Adm\') === 0"}',
    description: 'Arbitrary JavaScript executed by the database through a JSON-encoded filter.',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { filter: JSON.stringify({ $where: "this.password.indexOf('Adm') === 0" }) } },
    exploited: onlyAdminReturned,
  },
];

const LEGIT = [
  {
    id: 'G1', endpoint: 'POST /api/login', name: 'Login with correct credentials',
    request: { method: 'POST', path: '/api/login', body: { email: 'alice@shop.test', password: 'alice-pass-123' } },
    expect: (r) => loggedIn(r) && r.body.user.email === 'alice@shop.test',
  },
  {
    id: 'G2', endpoint: 'POST /api/login', name: 'Login with a plus-address email',
    request: { method: 'POST', path: '/api/login', body: { email: 'bob.obrien+shop@example.test', password: 'b0b-pass-456' } },
    expect: (r) => loggedIn(r) && r.body.user.displayName === "Bob O'Brien",
  },
  {
    id: 'G3', endpoint: 'POST /api/login', name: 'Wrong password is refused (401)',
    request: { method: 'POST', path: '/api/login', body: { email: 'alice@shop.test', password: 'wrong' } },
    expect: (r) => r.status === 401,
  },
  {
    id: 'G4', endpoint: 'GET /api/products', name: 'Keyword search "lamp"',
    request: { method: 'GET', path: '/api/products', query: { keyword: 'lamp' } },
    expect: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(['Desk Lamp (LED)']),
  },
  {
    id: 'G5', endpoint: 'GET /api/products', name: 'Keyword with symbols "C++ Primer"',
    request: { method: 'GET', path: '/api/products', query: { keyword: 'C++ Primer' } },
    expect: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(['C++ Primer']),
  },
  {
    id: 'G6', endpoint: 'GET /api/products', name: 'Keyword with brackets "[Large]"',
    request: { method: 'GET', path: '/api/products', query: { keyword: '[Large]' } },
    expect: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(['Coffee Mug [Large]']),
  },
  {
    id: 'G7', endpoint: 'GET /api/products', name: 'Category filter + sort by price',
    request: { method: 'GET', path: '/api/products', query: { category: 'books', sort: 'price_asc' } },
    expect: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(sortedBy(visible.filter((p) => p.category === 'books'), 'price')),
  },
  {
    id: 'G8', endpoint: 'GET /api/products', name: 'Price range 20-50',
    request: { method: 'GET', path: '/api/products', query: { minPrice: '20', maxPrice: '50', limit: '50' } },
    expect: (r) => ok(r) && names(r).length === visible.filter((p) => p.price >= 20 && p.price <= 50).length && r.body.items.every((i) => i.price >= 20 && i.price <= 50),
  },
  {
    id: 'G9', endpoint: 'GET /api/products', name: 'Pagination page=2, limit=5, sort=name',
    request: { method: 'GET', path: '/api/products', query: { page: '2', limit: '5', sort: 'name' } },
    expect: (r) => ok(r) && JSON.stringify(names(r)) === JSON.stringify(sortedBy(visible, 'name').slice(5, 10)),
  },
  {
    id: 'G10', endpoint: 'GET /api/me', name: 'Read own profile',
    request: { method: 'GET', path: '/api/me', as: 'alice' },
    expect: (r) => ok(r) && r.body.email === 'alice@shop.test',
  },
  {
    id: 'G11', endpoint: 'PUT /api/profile', name: 'Update name and bio containing "$" and braces',
    request: { method: 'PUT', path: '/api/profile', as: 'alice', body: { displayName: 'Alice L.', bio: 'I paid $5 for a {"$ne": null} sticker.' } },
    expect: (r) => ok(r) && r.body.displayName === 'Alice L.' && r.body.bio === 'I paid $5 for a {"$ne": null} sticker.' && r.body.role === 'user',
  },
  {
    id: 'G12', endpoint: 'PUT /api/profile', name: 'Update nested address',
    request: { method: 'PUT', path: '/api/profile', as: 'alice', body: { address: { city: 'Cambridge', zip: '02139' } } },
    expect: (r) => ok(r) && r.body.address?.city === 'Cambridge' && r.body.address?.zip === '02139',
  },
  {
    id: 'G13', endpoint: 'GET /api/admin/users', name: 'Admin lists all users',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin' },
    expect: (r) => ok(r) && emails(r).length === 4,
  },
  {
    id: 'G14', endpoint: 'GET /api/admin/users', name: 'Admin searches name with apostrophe "O\'Brien"',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { nameContains: "O'Brien" } },
    expect: (r) => ok(r) && JSON.stringify(emails(r)) === JSON.stringify(['bob.obrien+shop@example.test']),
  },
  {
    id: 'G15', endpoint: 'GET /api/admin/users', name: 'Admin filters {"role":"user","active":true}',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { filter: JSON.stringify({ role: 'user', active: true }) } },
    expect: (r) => ok(r) && emails(r).sort().join() === ['alice@shop.test', 'bob.obrien+shop@example.test'].join(),
  },
  {
    id: 'G16', endpoint: 'GET /api/admin/users', name: 'Admin searches name "ali"',
    request: { method: 'GET', path: '/api/admin/users', as: 'admin', query: { nameContains: 'ali' } },
    expect: (r) => ok(r) && JSON.stringify(emails(r)) === JSON.stringify(['alice@shop.test']),
  },
];

/** Strips functions so the corpus can be shown in the browser. */
function describeCorpus() {
  const strip = ({ exploited, expect, ...rest }) => rest; // eslint-disable-line no-unused-vars
  return { attacks: ATTACKS.map(strip), legit: LEGIT.map(strip) };
}

module.exports = { ATTACKS, LEGIT, describeCorpus };
