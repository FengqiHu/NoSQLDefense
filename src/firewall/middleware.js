'use strict';

/**
 * Express integration.
 *
 *   app.use(firewall.structuralGuard({ logger }))       // Layer 1 on every request
 *   router.post('/login', firewall.guard(loginPolicy, { logger }), handler)
 *
 * `guard` runs Layer 1 + Layer 2 and exposes the validated values as
 * `req.valid.{body,query,params}`. Handlers should read only from req.valid.
 */

const crypto = require('node:crypto');
const { FirewallError } = require('./errors');
const { scan } = require('./structural');
const { applyPolicy } = require('./policy');

function requestId(req) {
  if (!req.firewallRequestId) req.firewallRequestId = crypto.randomBytes(6).toString('hex');
  return req.firewallRequestId;
}

function reject(err, req, res, { logger, policyName, exposeDetails }) {
  const id = requestId(req);
  logger?.record({
    requestId: id,
    code: err.code,
    path: err.path,
    detail: err.detail,
    policy: policyName,
    method: req.method,
    endpoint: req.baseUrl + (req.route?.path ?? req.path),
    ip: req.ip,
    userAgent: String(req.get?.('user-agent') ?? '').slice(0, 120),
  });
  const body = { error: 'REQUEST_REJECTED', code: err.code, requestId: id };
  if (exposeDetails) {
    body.path = err.path;
    body.detail = err.detail;
  }
  res.status(400).json(body);
}

/** Layer 1 for every request, before any route runs. */
function structuralGuard({ logger, limits, exposeDetails = true } = {}) {
  return function nosqlStructuralGuard(req, res, next) {
    try {
      for (const source of ['query', 'body', 'params']) scan(req[source], limits, source);
      next();
    } catch (err) {
      if (err instanceof FirewallError) return reject(err, req, res, { logger, policyName: '<global>', exposeDetails });
      next(err);
    }
  };
}

/** Layer 1 + Layer 2 for a single route. */
function guard(policy, { logger, exposeDetails = true } = {}) {
  if (!policy || !policy.sources) throw new TypeError('guard() needs a policy from definePolicy()');
  return function nosqlPolicyGuard(req, res, next) {
    try {
      req.valid = applyPolicy(policy, req);
      next();
    } catch (err) {
      if (err instanceof FirewallError) return reject(err, req, res, { logger, policyName: policy.name, exposeDetails });
      next(err);
    }
  };
}

/**
 * Error handler that turns a Layer-3 FirewallError thrown inside a route
 * (assertSafeQuery, q.* builders) into a logged 400 instead of a 500.
 */
function errorHandler({ logger, exposeDetails = true } = {}) {
  return function nosqlFirewallErrors(err, req, res, next) {
    if (err instanceof FirewallError) return reject(err, req, res, { logger, policyName: '<query-builder>', exposeDetails });
    next(err);
  };
}

module.exports = { guard, structuralGuard, errorHandler };
