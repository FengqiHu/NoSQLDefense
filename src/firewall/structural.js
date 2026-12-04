'use strict';

/**
 * Layer 1: recursive structural validation.
 *
 * This layer knows nothing about the endpoint. It walks any value the client
 * sent (body, query string, route params, decoded JSON strings) and rejects
 * shapes that never belong in plain business data:
 *   - object keys that look like MongoDB operators ("$ne", "$where", ...)
 *   - dotted keys ("profile.role") that address nested document paths
 *   - prototype-pollution keys (__proto__, constructor, prototype)
 *   - excessive nesting depth, object width, array length or string length
 *   - anything that is not a JSON primitive, plain object or array
 */

const { ReasonCodes, FirewallError, joinPath } = require('./errors');

const DEFAULT_LIMITS = Object.freeze({
  maxDepth: 5,
  maxKeys: 50,
  maxArrayLength: 100,
  maxStringLength: 10_000,
});

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Throws FirewallError on the first violation; returns undefined otherwise.
 * @param {unknown} value
 * @param {object}  [options]
 * @param {string}  [path]
 */
function scan(value, options = {}, path = '') {
  const limits = { ...DEFAULT_LIMITS, ...options };
  walk(value, limits, path, 0);
}

function walk(value, limits, path, depth) {
  if (value === null || value === undefined) return;

  switch (typeof value) {
    case 'string':
      if (value.length > limits.maxStringLength) {
        throw new FirewallError(ReasonCodes.VALUE_TOO_LONG, path, `string longer than ${limits.maxStringLength} characters`);
      }
      return;
    case 'number':
    case 'boolean':
      return;
    case 'object':
      break;
    default:
      throw new FirewallError(ReasonCodes.NON_PLAIN_OBJECT, path, `unsupported value type ${typeof value}`);
  }

  if (depth >= limits.maxDepth) {
    throw new FirewallError(ReasonCodes.MAX_DEPTH_EXCEEDED, path, `nesting deeper than ${limits.maxDepth} levels`);
  }

  if (Array.isArray(value)) {
    if (value.length > limits.maxArrayLength) {
      throw new FirewallError(ReasonCodes.ARRAY_TOO_LARGE, path, `array longer than ${limits.maxArrayLength} items`);
    }
    for (let i = 0; i < value.length; i++) walk(value[i], limits, joinPath(path, i), depth + 1);
    return;
  }

  if (!isPlainObject(value)) {
    throw new FirewallError(ReasonCodes.NON_PLAIN_OBJECT, path, 'only plain JSON objects are accepted');
  }

  // Reflect.ownKeys also returns an own "__proto__" property created by JSON.parse.
  const keys = Reflect.ownKeys(value);
  if (keys.length > limits.maxKeys) {
    throw new FirewallError(ReasonCodes.TOO_MANY_KEYS, path, `object has more than ${limits.maxKeys} keys`);
  }
  for (const key of keys) {
    if (typeof key !== 'string') {
      throw new FirewallError(ReasonCodes.NON_PLAIN_OBJECT, path, 'symbol keys are not allowed');
    }
    const keyPath = joinPath(path, key);
    if (key.startsWith('$')) {
      throw new FirewallError(ReasonCodes.DISALLOWED_OPERATOR, keyPath, 'keys beginning with "$" are reserved for MongoDB operators');
    }
    if (key.includes('.')) {
      throw new FirewallError(ReasonCodes.DOTTED_KEY, keyPath, 'keys containing "." address nested document paths');
    }
    if (FORBIDDEN_KEYS.has(key)) {
      throw new FirewallError(ReasonCodes.FORBIDDEN_KEY, keyPath, 'prototype-related keys are not allowed');
    }
    if (key.includes('\0')) {
      throw new FirewallError(ReasonCodes.FORBIDDEN_KEY, keyPath, 'keys may not contain NUL bytes');
    }
    walk(value[key], limits, keyPath, depth + 1);
  }
}

module.exports = { scan, isPlainObject, DEFAULT_LIMITS };
