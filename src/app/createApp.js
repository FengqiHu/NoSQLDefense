'use strict';

const express = require('express');
const firewall = require('../firewall');
const { naiveRoutes } = require('./routes/naive');
const { schemaOnlyRoutes } = require('./routes/schemaOnly');
const { firewallRoutes } = require('./routes/firewall');
const { sanitizeFilterRoutes } = require('./routes/sanitizeFilter');
const { blacklistSanitizer } = require('./blacklist');

const MODES = ['vulnerable', 'blacklist', 'schema', 'sanitizeFilter', 'firewall'];

const MODE_LABELS = {
  vulnerable: 'Vulnerable baseline',
  blacklist: 'Blacklist sanitization',
  schema: 'Schema validation only',
  sanitizeFilter: 'Mongoose sanitizeFilter',
  firewall: 'Layered Query Firewall',
};

/**
 * Builds the shop API in one of four configurations.
 * @param {object} opts
 * @param {'vulnerable'|'blacklist'|'schema'|'firewall'} opts.mode
 * @param {object} opts.models   from registerModels(conn)
 * @param {AuditLogger} [opts.logger]  firewall audit log (firewall mode)
 */
function createApp({ mode, models, logger }) {
  if (!MODES.includes(mode)) throw new Error(`unknown mode ${mode}`);
  const app = express();
  // Nested query-string parsing (?a[$ne]=1 -> { a: { $ne: '1' } }) is Express 4's
  // default and still widely enabled; it is the classic query-string vector.
  app.set('query parser', 'extended');
  app.disable('x-powered-by');
  app.use(express.json({ limit: '32kb' }));

  const api = express.Router();
  if (mode === 'vulnerable') {
    api.use(naiveRoutes(models));
  } else if (mode === 'blacklist') {
    api.use(blacklistSanitizer());
    api.use(naiveRoutes(models));
  } else if (mode === 'schema') {
    api.use(schemaOnlyRoutes(models));
  } else if (mode === 'sanitizeFilter') {
    api.use(sanitizeFilterRoutes(models));
    api.use((err, req, res, next) => {
      if (err.name === 'CastError' || err.name === 'MongooseError') {
        return res.status(400).json({ error: 'INVALID_FILTER' });
      }
      next(err);
    });
  } else {
    const auditLogger = logger || new firewall.AuditLogger();
    api.use(firewall.structuralGuard({ logger: auditLogger }));
    api.use(firewallRoutes(models, { logger: auditLogger }));
    api.use(firewall.errorHandler({ logger: auditLogger }));
    app.locals.auditLogger = auditLogger;
  }
  app.use('/api', api);

  app.use((req, res) => res.status(404).json({ error: 'NOT_FOUND' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'MALFORMED_JSON' });
    if (process.env.LOG_ERRORS) console.error(`[${mode}]`, err.message);
    res.status(500).json({ error: 'INTERNAL_ERROR' });
  });
  return app;
}

module.exports = { createApp, MODES, MODE_LABELS };
