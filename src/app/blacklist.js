'use strict';

/**
 * "Basic blacklist sanitization" configuration: an express-mongo-sanitize
 * style middleware that recursively deletes keys starting with "$" or
 * containing "." from req.body and req.query.
 */

function strip(value) {
  if (Array.isArray(value)) return value.map(strip);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, v] of Object.entries(value)) {
      if (key.startsWith('$') || key.includes('.')) continue;
      out[key] = strip(v);
    }
    return out;
  }
  return value;
}

function blacklistSanitizer() {
  return function sanitize(req, res, next) {
    if (req.body) req.body = strip(req.body);
    // Express 5 exposes req.query as a getter; shadow it with the sanitized copy.
    Object.defineProperty(req, 'query', { value: strip(req.query), writable: true, configurable: true, enumerable: true });
    next();
  };
}

module.exports = { blacklistSanitizer, strip };
