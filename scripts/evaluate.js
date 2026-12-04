'use strict';

/**
 * Evaluation: compares the five configurations on
 *   1. attack blocking         (17 attacks, oracle-checked)
 *   2. legitimate requests     (16 functional requests; false positives)
 *   3. end-to-end latency      (sequential HTTP requests, per endpoint)
 *   4. validation cost         (micro-benchmark of the firewall alone)
 *   5. developer effort        (lines of policy / handler code)
 *
 * Writes results/results.json and results/RESULTS.md.
 *   node scripts/evaluate.js [--iterations 300]
 */

const fs = require('node:fs');
const path = require('node:path');
const { startAll } = require('../src/server');
const { ATTACKS, LEGIT } = require('../src/eval/corpus');
const { runCase, send, login } = require('../src/eval/harness');
const { MODES, MODE_LABELS } = require('../src/app/createApp');
const { applyPolicy, scan } = require('../src/firewall');
const policies = require('../src/app/policies');

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, 'results');
const argIdx = process.argv.indexOf('--iterations');
const ITERATIONS = argIdx > 0 ? Number(process.argv[argIdx + 1]) : 300;
const WARMUP = 30;

const pct = (n, d) => (d ? `${Math.round((n / d) * 100)}%` : 'n/a');
const round = (x, d = 3) => Math.round(x * 10 ** d) / 10 ** d;

function stats(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const at = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { n: s.length, mean: round(s.reduce((a, b) => a + b, 0) / s.length), p50: round(at(0.5)), p95: round(at(0.95)) };
}

async function securityMatrix(lab) {
  const matrix = {};
  for (const mode of MODES) {
    matrix[mode] = {};
    for (const c of [...ATTACKS, ...LEGIT]) {
      const r = await runCase(`${lab.baseUrl}/${mode}`, c, { reseed: lab.contexts[mode].reseed });
      matrix[mode][c.id] = { outcome: r.outcome, status: r.response.status, code: r.response.body?.code };
    }
    process.stdout.write(`  security matrix: ${mode} done\n`);
  }
  return matrix;
}

const LATENCY_CASES = ['G1', 'G4', 'G9', 'G11', 'G15'];

async function latency(lab) {
  // Modes are sampled round-robin (in a rotating order) so that JIT warm-up,
  // connection-pool state and background noise affect all of them equally.
  const ctx = {};
  for (const mode of MODES) {
    const base = `${lab.baseUrl}/${mode}`;
    await lab.contexts[mode].reseed();
    ctx[mode] = { base, tokens: { alice: await login(base, 'alice'), admin: await login(base, 'admin') } };
  }
  const samples = Object.fromEntries(MODES.map((m) => [m, Object.fromEntries(LATENCY_CASES.map((id) => [id, []]))]));
  for (let i = 0; i < WARMUP + ITERATIONS; i++) {
    for (const id of LATENCY_CASES) {
      const c = LEGIT.find((x) => x.id === id);
      const order = MODES.map((_, k) => MODES[(k + i) % MODES.length]);
      for (const mode of order) {
        const token = c.request.as ? ctx[mode].tokens[c.request.as] : undefined;
        const { ms } = await send(ctx[mode].base, c.request, token);
        if (i >= WARMUP) samples[mode][id].push(ms);
      }
    }
  }
  const out = {};
  for (const mode of MODES) out[mode] = Object.fromEntries(LATENCY_CASES.map((id) => [id, stats(samples[mode][id])]));
  process.stdout.write('  latency done\n');
  return out;
}

function microbenchmark() {
  const cases = {
    'login (2 fields)': [policies.login, { params: {}, query: {}, body: { email: 'alice@shop.test', password: 'alice-pass-123' } }],
    'product search (7 fields)': [policies.productSearch, { params: {}, body: undefined, query: { keyword: 'lamp', category: 'home', minPrice: '10', maxPrice: '50', sort: 'price_asc', page: '2', limit: '20' } }],
    'profile update (nested)': [policies.profileUpdate, { params: {}, query: {}, body: { displayName: 'Alice L.', bio: 'Hello there', address: { city: 'Cambridge', zip: '02139' } } }],
    'admin search (JSON filter)': [policies.adminUserSearch, { params: {}, body: undefined, query: { nameContains: 'ali', filter: '{"role":"user","active":true}' } }],
  };
  const N = 100_000;
  const out = {};
  for (const [name, [policy, req]] of Object.entries(cases)) {
    for (let i = 0; i < 5_000; i++) applyPolicy(policy, req);
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < N; i++) applyPolicy(policy, req);
    const t1 = process.hrtime.bigint();
    out[name] = round(Number(t1 - t0) / N / 1000, 2); // microseconds per request
  }
  const big = { items: Array.from({ length: 50 }, (_, i) => ({ id: i, name: `item ${i}`, tags: ['a', 'b'], meta: { x: i } })) };
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < 20_000; i++) scan(big);
  out['layer 1 scan, 50-item body (~300 values)'] = round(Number(process.hrtime.bigint() - t0) / 20_000 / 1000, 2);
  return out;
}

function codeLines(file) {
  return fs
    .readFileSync(path.join(ROOT, file), 'utf8')
    .split('\n')
    .filter((l) => l.trim() && !/^\s*(\/\/|\/\*|\*)/.test(l)).length;
}

function policyLinesPerEndpoint() {
  const lines = fs.readFileSync(path.join(ROOT, 'src/app/policies.js'), 'utf8').split('\n');
  const out = {};
  let current = null;
  for (const line of lines) {
    const m = /^const (\w+) = definePolicy\(/.exec(line);
    if (m) current = m[1];
    else if (/^(const |module\.exports)/.test(line)) current = null;
    if (current && line.trim() && !line.trim().startsWith('//')) out[current] = (out[current] || 0) + 1;
  }
  return out;
}

function developerEffort() {
  return {
    policyLinesPerEndpoint: policyLinesPerEndpoint(),
    files: {
      'firewall library (reusable, written once)': ['errors.js', 'structural.js', 'policy.js', 'query.js', 'audit.js', 'middleware.js', 'index.js'].reduce((n, f) => n + codeLines(`src/firewall/${f}`), 0),
      'policies.js (all endpoints)': codeLines('src/app/policies.js'),
      'firewall route handlers': codeLines('src/app/routes/firewall.js'),
      'vulnerable route handlers': codeLines('src/app/routes/naive.js'),
      'schema-only route handlers': codeLines('src/app/routes/schemaOnly.js'),
      'blacklist middleware': codeLines('src/app/blacklist.js'),
    },
  };
}

function cell(entry) {
  const icon = { EXPLOITED: '❌ exploited', BLOCKED: '✅ blocked', NEUTRALIZED: '✅ neutralized', ERROR: '⚠️ 5xx', PASS: '✅', FAIL: '❌' }[entry.outcome];
  return entry.code ? `${icon} \`${entry.code}\`` : icon;
}

function markdown(results) {
  const { matrix, latency: lat, micro, effort, meta } = results;
  const L = [];
  L.push('# Evaluation results', '');
  L.push(`Generated ${meta.generatedAt} · Node ${meta.node} · MongoDB at ${meta.mongo} · ${meta.iterations} timed requests per endpoint`, '');

  L.push('## Summary', '');
  L.push(`| Configuration | Attacks defended (of ${ATTACKS.length}) | Legitimate requests served (of ${LEGIT.length}) | Median latency overhead vs baseline |`);
  L.push('|---|---|---|---|');
  const baseMedian = LATENCY_CASES.reduce((a, id) => a + lat.vulnerable[id].p50, 0) / LATENCY_CASES.length;
  for (const mode of MODES) {
    const defended = ATTACKS.filter((a) => ['BLOCKED', 'NEUTRALIZED'].includes(matrix[mode][a.id].outcome)).length;
    const legit = LEGIT.filter((c) => matrix[mode][c.id].outcome === 'PASS').length;
    const med = LATENCY_CASES.reduce((a, id) => a + lat[mode][id].p50, 0) / LATENCY_CASES.length;
    const overhead = mode === 'vulnerable' ? '—' : `${med - baseMedian >= 0 ? '+' : ''}${round(med - baseMedian, 3)} ms (${round(((med - baseMedian) / baseMedian) * 100, 1)}%)`;
    L.push(`| ${MODE_LABELS[mode]} | ${defended} (${pct(defended, ATTACKS.length)}) | ${legit} (${pct(legit, LEGIT.length)}) | ${overhead} |`);
  }
  L.push('');

  L.push('## Attacks', '');
  L.push(`| ID | Endpoint | Attack | ${MODES.map((m) => MODE_LABELS[m]).join(' | ')} |`);
  L.push(`|---|---|---|${MODES.map(() => '---').join('|')}|`);
  for (const a of ATTACKS) {
    L.push(`| ${a.id} | \`${a.endpoint}\` | **${a.category}**<br>\`${a.name.replace(/\|/g, '\\|')}\` | ${MODES.map((m) => cell(matrix[m][a.id])).join(' | ')} |`);
  }
  L.push('');
  L.push('*blocked* = rejected with 4xx and no effect; *neutralized* = accepted but the attack had no effect (e.g. the value was matched literally); *exploited* = the oracle confirmed the attack reached its goal.', '');

  L.push('## Legitimate requests (false positives / functional bugs)', '');
  L.push(`| ID | Endpoint | Request | ${MODES.map((m) => MODE_LABELS[m]).join(' | ')} |`);
  L.push(`|---|---|---|${MODES.map(() => '---').join('|')}|`);
  for (const c of LEGIT) {
    L.push(`| ${c.id} | \`${c.endpoint}\` | ${c.name} | ${MODES.map((m) => `${cell(matrix[m][c.id])}${matrix[m][c.id].outcome === 'FAIL' ? ` (HTTP ${matrix[m][c.id].status})` : ''}`).join(' | ')} |`);
  }
  L.push('');

  L.push('## End-to-end latency (ms, sequential, localhost)', '');
  L.push(`| Request | ${MODES.map((m) => `${MODE_LABELS[m]} p50 / p95`).join(' | ')} |`);
  L.push(`|---|${MODES.map(() => '---').join('|')}|`);
  for (const id of LATENCY_CASES) {
    const c = LEGIT.find((x) => x.id === id);
    L.push(`| ${id} ${c.name} | ${MODES.map((m) => `${lat[m][id].p50} / ${lat[m][id].p95}`).join(' | ')} |`);
  }
  L.push('');

  L.push('## Firewall validation cost (micro-benchmark, no I/O)', '');
  L.push('| Policy | µs per request |', '|---|---|');
  for (const [k, v] of Object.entries(micro)) L.push(`| ${k} | ${v} |`);
  L.push('');

  L.push('## Developer effort', '');
  L.push('| Endpoint policy | Lines |', '|---|---|');
  for (const [k, v] of Object.entries(effort.policyLinesPerEndpoint)) L.push(`| \`${k}\` | ${v} |`);
  L.push('', '| Component | Non-blank, non-comment lines |', '|---|---|');
  for (const [k, v] of Object.entries(effort.files)) L.push(`| ${k} | ${v} |`);
  L.push('');
  return L.join('\n');
}

async function main() {
  console.log('Starting lab...');
  const lab = await startAll({ port: 0, dbPrefix: 'nosqlfw_eval', quiet: true });
  try {
    const matrix = await securityMatrix(lab);
    const lat = await latency(lab);
    console.log('  micro-benchmark...');
    const micro = microbenchmark();
    const results = {
      meta: { generatedAt: new Date().toISOString(), node: process.version, mongo: process.env.MONGO_URL || 'mongodb://127.0.0.1:27017', iterations: ITERATIONS },
      matrix,
      latency: lat,
      micro,
      effort: developerEffort(),
    };
    fs.mkdirSync(OUT, { recursive: true });
    fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, null, 2));
    fs.writeFileSync(path.join(OUT, 'RESULTS.md'), markdown(results));
    console.log(`\nWrote ${path.relative(ROOT, path.join(OUT, 'RESULTS.md'))} and results.json\n`);
    console.log(markdown(results).split('## Attacks')[0]);
  } finally {
    for (const mode of MODES) await lab.contexts[mode].conn.dropDatabase();
    await lab.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
