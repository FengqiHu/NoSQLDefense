'use strict';

/**
 * nosql-firewall: a schema-aware NoSQL query firewall for Express + MongoDB.
 *
 *   Layer 1  structural.js  recursive structural validation ($ keys, dotted keys, depth, sizes)
 *   Layer 2  policy.js      endpoint-specific allow-list policies (fields, types, ranges)
 *   Layer 3  query.js       safe query construction + final query assertion
 *            audit.js       rejection log with reason codes
 *            middleware.js  Express glue
 */

const { ReasonCodes, FirewallError } = require('./errors');
const { scan } = require('./structural');
const { t, definePolicy, applyPolicy } = require('./policy');
const { q, escapeRegex, assertSafeQuery } = require('./query');
const { AuditLogger } = require('./audit');
const { guard, structuralGuard, errorHandler } = require('./middleware');

module.exports = {
  // policy authoring
  t,
  definePolicy,
  // express
  guard,
  structuralGuard,
  errorHandler,
  // safe query construction
  q,
  escapeRegex,
  assertSafeQuery,
  // lower level
  scan,
  applyPolicy,
  AuditLogger,
  ReasonCodes,
  FirewallError,
};
