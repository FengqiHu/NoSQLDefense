'use strict';

/**
 * Runs corpus cases against a live configuration over HTTP.
 *
 * Attack outcomes:
 *   EXPLOITED    the oracle says the attack reached its goal
 *   BLOCKED      the request was rejected with a 4xx and had no effect
 *   NEUTRALIZED  the request was accepted (2xx) but the attack had no effect
 *   ERROR        the request crashed the endpoint (5xx) without meeting the oracle
 * BLOCKED and NEUTRALIZED count as defended.
 */

const { USERS } = require('../app/seed');

const CREDENTIALS = Object.fromEntries(
  USERS.map((u) => [u.email.split('@')[0].split('.')[0], { email: u.email, password: u.password }]),
);

function buildUrl(baseUrl, { path, query }) {
  if (!query) return baseUrl + path;
  const qs = typeof query === 'string' ? query : new URLSearchParams(query).toString();
  return `${baseUrl}${path}?${qs}`;
}

async function send(baseUrl, request, token) {
  const headers = { accept: 'application/json' };
  if (request.body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  const started = performance.now();
  const res = await fetch(buildUrl(baseUrl, request), {
    method: request.method,
    headers,
    body: request.body !== undefined ? JSON.stringify(request.body) : undefined,
  });
  const ms = performance.now() - started;
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, body, ms };
}

async function login(baseUrl, who) {
  const cred = CREDENTIALS[who];
  if (!cred) throw new Error(`unknown seeded user ${who}`);
  const r = await send(baseUrl, { method: 'POST', path: '/api/login', body: cred });
  if (r.status !== 200) throw new Error(`could not log in as ${who} (HTTP ${r.status})`);
  return r.body.token;
}

function classifyAttack(testCase, res) {
  let exploited = false;
  try {
    exploited = Boolean(testCase.exploited(res));
  } catch {
    exploited = false;
  }
  if (exploited) return 'EXPLOITED';
  if (res.status >= 500) return 'ERROR';
  if (res.status >= 400) return 'BLOCKED';
  return 'NEUTRALIZED';
}

/**
 * @param {string} baseUrl  e.g. http://127.0.0.1:3000/firewall
 * @param {object} testCase attack or legit case from corpus.js
 * @param {object} opts
 * @param {() => Promise<void>} [opts.reseed]  restore fixture data before the case
 */
async function runCase(baseUrl, testCase, { reseed } = {}) {
  if (reseed) await reseed();
  const token = testCase.request.as ? await login(baseUrl, testCase.request.as) : undefined;
  const res = await send(baseUrl, testCase.request, token);
  if (testCase.exploited) {
    const outcome = classifyAttack(testCase, res);
    return { id: testCase.id, kind: 'attack', outcome, defended: outcome === 'BLOCKED' || outcome === 'NEUTRALIZED', response: res };
  }
  let pass = false;
  try {
    pass = Boolean(testCase.expect(res));
  } catch {
    pass = false;
  }
  return { id: testCase.id, kind: 'legit', outcome: pass ? 'PASS' : 'FAIL', pass, response: res };
}

module.exports = { runCase, send, login, buildUrl, CREDENTIALS };
