'use strict';

/**
 * Reason codes attached to every rejected request. They are stable strings so
 * that logs, dashboards and tests can depend on them.
 */
const ReasonCodes = Object.freeze({
  // Layer 1 – recursive structural validation (policy independent)
  DISALLOWED_OPERATOR: 'DISALLOWED_OPERATOR', // key starts with "$"
  DOTTED_KEY: 'DOTTED_KEY', // key contains "." (path traversal into sub-documents)
  FORBIDDEN_KEY: 'FORBIDDEN_KEY', // __proto__, constructor, prototype
  MAX_DEPTH_EXCEEDED: 'MAX_DEPTH_EXCEEDED',
  TOO_MANY_KEYS: 'TOO_MANY_KEYS',
  ARRAY_TOO_LARGE: 'ARRAY_TOO_LARGE',
  VALUE_TOO_LONG: 'VALUE_TOO_LONG',
  NON_PLAIN_OBJECT: 'NON_PLAIN_OBJECT',

  // Layer 2 – endpoint specific policy
  UNEXPECTED_FIELD: 'UNEXPECTED_FIELD',
  MISSING_FIELD: 'MISSING_FIELD',
  INVALID_TYPE: 'INVALID_TYPE',
  INVALID_VALUE: 'INVALID_VALUE',
  UNEXPECTED_SOURCE: 'UNEXPECTED_SOURCE', // e.g. query string sent to a body-only endpoint
  MALFORMED_JSON: 'MALFORMED_JSON',

  // Layer 3 – safe query construction guard
  UNSAFE_QUERY: 'UNSAFE_QUERY',
});

class FirewallError extends Error {
  /**
   * @param {string} code   one of ReasonCodes
   * @param {string} path   location of the offending value, e.g. "body.password.$ne"
   * @param {string} detail human readable explanation (never contains raw user values)
   */
  constructor(code, path, detail) {
    super(`${code} at ${path || '<root>'}: ${detail}`);
    this.name = 'FirewallError';
    this.code = code;
    this.path = path;
    this.detail = detail;
  }
}

/** Builds "a.b[2].c" style paths. */
function joinPath(base, key) {
  if (typeof key === 'number') return `${base}[${key}]`;
  return base ? `${base}.${key}` : String(key);
}

function typeName(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

module.exports = { ReasonCodes, FirewallError, joinPath, typeName };
