'use strict';

/**
 * Starts all four configurations side by side, each with its own database:
 *
 *   http://127.0.0.1:3000/vulnerable/api/...
 *   http://127.0.0.1:3000/blacklist/api/...
 *   http://127.0.0.1:3000/schema/api/...
 *   http://127.0.0.1:3000/firewall/api/...
 *   http://127.0.0.1:3000/            demo page (attack matrix)
 *
 * The lab is intentionally vulnerable: it listens on 127.0.0.1 only.
 */

const path = require('node:path');
const express = require('express');
const mongoose = require('mongoose');
const firewall = require('./firewall');
const { registerModels } = require('./app/models');
const { seed } = require('./app/seed');
const { createApp, MODES, MODE_LABELS } = require('./app/createApp');
const { ATTACKS, LEGIT, describeCorpus } = require('./eval/corpus');
const { runCase } = require('./eval/harness');

const DEFAULT_MONGO = process.env.MONGO_URL || 'mongodb://127.0.0.1:27017';

async function startAll({ port = 3000, host = '127.0.0.1', mongoUrl = DEFAULT_MONGO, dbPrefix = 'nosqlfw', auditFile, quiet = false } = {}) {
  const contexts = {};
  for (const mode of MODES) {
    const conn = await mongoose.createConnection(`${mongoUrl}/${dbPrefix}_${mode}`, { serverSelectionTimeoutMS: 5000 }).asPromise();
    const models = registerModels(conn);
    await Promise.all(Object.values(models).map((m) => m.init()));
    await seed(models);
    const logger = mode === 'firewall' ? new firewall.AuditLogger({ file: auditFile, console: !quiet }) : undefined;
    contexts[mode] = { conn, models, logger, reseed: () => seed(models), queue: Promise.resolve() };
  }

  const root = express();
  root.disable('x-powered-by');
  for (const mode of MODES) root.use(`/${mode}`, createApp({ mode, models: contexts[mode].models, logger: contexts[mode].logger }));

  // ------------------------------------------------------------ demo API
  const cases = new Map([...ATTACKS, ...LEGIT].map((c) => [c.id, c]));
  const demoRun = firewall.definePolicy({
    name: 'demo.run',
    body: { mode: firewall.t.enum(MODES), id: firewall.t.enum([...cases.keys()]) },
  });
  root.get('/demo/corpus', (req, res) => res.json({ modes: MODES.map((m) => ({ id: m, label: MODE_LABELS[m] })), ...describeCorpus() }));
  root.post('/demo/run', express.json(), firewall.guard(demoRun), async (req, res, next) => {
    const { mode, id } = req.valid.body;
    const ctx = contexts[mode];
    // Cases reseed the database, so run them one at a time per configuration.
    const job = ctx.queue.then(() => runCase(`${baseUrl}/${mode}`, cases.get(id), { reseed: ctx.reseed }));
    ctx.queue = job.catch(() => {});
    try {
      res.json(await job);
    } catch (err) {
      next(err);
    }
  });
  root.get('/demo/security-events', (req, res) => res.json(contexts.firewall.logger.summary()));
  root.use(express.static(path.join(__dirname, '..', 'public')));

  const server = await new Promise((resolve) => {
    const s = root.listen(port, host, () => resolve(s));
  });
  const baseUrl = `http://${host}:${server.address().port}`;

  async function close() {
    await new Promise((resolve) => server.close(resolve));
    await Promise.all(Object.values(contexts).map((c) => c.conn.close()));
  }

  return { server, baseUrl, contexts, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  startAll({ port, auditFile: path.join(__dirname, '..', 'logs', 'security.log') })
    .then(({ baseUrl }) => {
      console.log(`NoSQL injection lab running at ${baseUrl}`);
      for (const mode of MODES) console.log(`  ${MODE_LABELS[mode].padEnd(26)} ${baseUrl}/${mode}/api`);
    })
    .catch((err) => {
      console.error('Failed to start:', err.message);
      console.error('Is MongoDB running? Set MONGO_URL if it is not at mongodb://127.0.0.1:27017');
      process.exit(1);
    });
}

module.exports = { startAll };
