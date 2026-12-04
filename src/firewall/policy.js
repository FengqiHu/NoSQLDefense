'use strict';

/**
 * Layer 2: endpoint-specific query policies.
 *
 * A policy is an allow-list: every accepted field is declared with a type and
 * constraints. Anything else (unknown fields, wrong types, objects where a
 * string is expected, out-of-range numbers, values outside an enum) is
 * rejected with a reason code. The output of a successful validation is a
 * brand-new, deeply frozen object built only from declared keys, so nothing
 * from the raw request object can leak into later code by accident.
 */

const { ReasonCodes, FirewallError, joinPath, typeName } = require('./errors');
const { scan, isPlainObject } = require('./structural');

const SOURCES = ['params', 'query', 'body'];
const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/;
const OBJECT_ID_RE = /^[a-f0-9]{24}$/i;
const NUMERIC_RE = /^-?\d+(\.\d+)?$/;
const INTEGER_RE = /^-?\d+$/;

/* ------------------------------------------------------------------ types */

function base(kind, opts, check) {
  return Object.freeze({
    kind,
    optional: Boolean(opts.optional) || opts.default !== undefined,
    default: opts.default,
    sensitive: Boolean(opts.sensitive), // never echoed into logs
    check,
  });
}

function invalidType(path, expected, value) {
  return new FirewallError(ReasonCodes.INVALID_TYPE, path, `expected ${expected}, received ${typeName(value)}`);
}

function invalidValue(path, detail) {
  return new FirewallError(ReasonCodes.INVALID_VALUE, path, detail);
}

const t = {
  string(opts = {}) {
    const { minLength = 0, maxLength = 256, pattern, trim = true, lowercase = false } = opts;
    return base('string', opts, (value, path) => {
      if (typeof value !== 'string') throw invalidType(path, 'string', value);
      let v = trim ? value.trim() : value;
      if (lowercase) v = v.toLowerCase();
      if (v.length < minLength) throw invalidValue(path, `shorter than ${minLength} characters`);
      if (v.length > maxLength) throw invalidValue(path, `longer than ${maxLength} characters`);
      if (pattern && !pattern.test(v)) throw invalidValue(path, 'does not match the allowed pattern');
      return v;
    });
  },

  email(opts = {}) {
    const inner = t.string({ maxLength: 254, lowercase: true, pattern: EMAIL_RE, ...opts });
    return base('email', opts, inner.check);
  },

  number(opts = {}) {
    return numeric('number', opts, false);
  },

  int(opts = {}) {
    return numeric('int', opts, true);
  },

  boolean(opts = {}) {
    return base('boolean', opts, (value, path, ctx) => {
      if (typeof value === 'boolean') return value;
      if (ctx.coerce && (value === 'true' || value === 'false')) return value === 'true';
      throw invalidType(path, 'boolean', value);
    });
  },

  enum(values, opts = {}) {
    const allowed = new Set(values);
    return base('enum', opts, (value, path) => {
      if (typeof value !== 'string' && typeof value !== 'number') throw invalidType(path, 'enum value', value);
      if (!allowed.has(value)) throw invalidValue(path, `must be one of: ${[...allowed].join(', ')}`);
      return value;
    });
  },

  objectId(opts = {}) {
    return base('objectId', opts, (value, path) => {
      if (typeof value !== 'string') throw invalidType(path, 'ObjectId string', value);
      if (!OBJECT_ID_RE.test(value)) throw invalidValue(path, 'not a 24 character hex ObjectId');
      return value.toLowerCase();
    });
  },

  array(item, opts = {}) {
    const { minItems = 0, maxItems = 20, unique = false } = opts;
    return base('array', opts, (value, path, ctx) => {
      if (!Array.isArray(value)) throw invalidType(path, 'array', value);
      if (value.length < minItems) throw invalidValue(path, `fewer than ${minItems} items`);
      if (value.length > maxItems) throw new FirewallError(ReasonCodes.ARRAY_TOO_LARGE, path, `more than ${maxItems} items`);
      const out = value.map((v, i) => item.check(v, joinPath(path, i), ctx));
      if (unique && new Set(out.map((v) => JSON.stringify(v))).size !== out.length) {
        throw invalidValue(path, 'items must be unique');
      }
      return out;
    });
  },

  object(fields, opts = {}) {
    const compiled = compileFields(fields);
    return base('object', opts, (value, path, ctx) => validateFields(compiled, value, path, ctx));
  },

  /**
   * A JSON document transported inside a string (e.g. ?filter={"role":"user"}).
   * The string is decoded, run through Layer 1 again, and validated against
   * `inner`. A blacklist sanitizer never sees inside such strings; this does.
   */
  json(inner, opts = {}) {
    const { maxLength = 2_000 } = opts;
    return base('json', opts, (value, path, ctx) => {
      if (typeof value !== 'string') throw invalidType(path, 'JSON string', value);
      if (value.length > maxLength) throw invalidValue(path, `longer than ${maxLength} characters`);
      let decoded;
      try {
        decoded = JSON.parse(value);
      } catch {
        throw new FirewallError(ReasonCodes.MALFORMED_JSON, path, 'not valid JSON');
      }
      scan(decoded, ctx.limits, path);
      // Values inside JSON are already typed, so no string->number coercion here.
      return inner.check(decoded, path, { ...ctx, coerce: false });
    });
  },
};

function numeric(kind, opts, integer) {
  const { min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER } = opts;
  return base(kind, opts, (value, path, ctx) => {
    let v = value;
    if (typeof v === 'string' && ctx.coerce && (integer ? INTEGER_RE : NUMERIC_RE).test(v.trim())) v = Number(v);
    if (typeof v !== 'number' || !Number.isFinite(v)) throw invalidType(path, integer ? 'integer' : 'number', value);
    if (integer && !Number.isInteger(v)) throw invalidType(path, 'integer', value);
    if (v < min || v > max) throw invalidValue(path, `must be between ${min} and ${max}`);
    return v;
  });
}

/* --------------------------------------------------------------- policies */

function compileFields(fields) {
  if (!isPlainObject(fields)) throw new TypeError('policy fields must be a plain object');
  for (const [name, type] of Object.entries(fields)) {
    if (!type || typeof type.check !== 'function') throw new TypeError(`field "${name}" has no type; use t.*()`);
    if (name.startsWith('$') || name.includes('.')) throw new TypeError(`field name "${name}" is not allowed`);
  }
  return Object.freeze({ ...fields });
}

function validateFields(fields, value, path, ctx) {
  if (value === undefined || value === null) value = {};
  if (!isPlainObject(value)) throw invalidType(path, 'object', value);

  for (const key of Object.keys(value)) {
    if (!Object.prototype.hasOwnProperty.call(fields, key)) {
      throw new FirewallError(ReasonCodes.UNEXPECTED_FIELD, joinPath(path, key), 'field is not part of this endpoint policy');
    }
  }

  const out = {};
  for (const [key, type] of Object.entries(fields)) {
    const fieldPath = joinPath(path, key);
    let raw = value[key];
    // Query strings cannot express "absent" vs "empty"; treat ?x= as absent.
    if (ctx.coerce && raw === '') raw = undefined;
    if (raw === undefined) {
      if (type.default !== undefined) out[key] = type.default;
      else if (!type.optional) throw new FirewallError(ReasonCodes.MISSING_FIELD, fieldPath, 'required field is missing');
      continue;
    }
    out[key] = type.check(raw, fieldPath, ctx);
  }
  return Object.freeze(out);
}

/**
 * definePolicy({ name, body: {...fields}, query: {...fields}, params: {...fields}, limits })
 *
 * Sources that are not declared must be empty: a login endpoint that only
 * declares `body` rejects any query-string parameter.
 */
function definePolicy(spec) {
  if (!spec || typeof spec.name !== 'string') throw new TypeError('policy needs a name');
  const sources = {};
  for (const source of SOURCES) {
    if (spec[source] !== undefined) sources[source] = compileFields(spec[source]);
  }
  for (const key of Object.keys(spec)) {
    if (!['name', 'limits', 'description', ...SOURCES].includes(key)) throw new TypeError(`unknown policy option "${key}"`);
  }
  return Object.freeze({ name: spec.name, description: spec.description, sources: Object.freeze(sources), limits: spec.limits || {} });
}

function isEmpty(value) {
  if (value === undefined || value === null) return true;
  if (isPlainObject(value)) return Object.keys(value).length === 0;
  return false;
}

/**
 * Runs Layer 1 + Layer 2 against an Express-like request.
 * Returns { params, query, body } containing only validated values.
 */
function applyPolicy(policy, req) {
  const result = {};
  for (const source of SOURCES) {
    const raw = req[source];
    const fields = policy.sources[source];
    // Layer 1 runs on everything, even sources the policy does not use.
    scan(raw, policy.limits, source);
    if (!fields) {
      if (!isEmpty(raw)) {
        throw new FirewallError(ReasonCodes.UNEXPECTED_SOURCE, source, `this endpoint does not accept ${source} parameters`);
      }
      result[source] = Object.freeze({});
      continue;
    }
    const ctx = { coerce: source !== 'body', limits: policy.limits };
    result[source] = validateFields(fields, raw, source, ctx);
  }
  return Object.freeze(result);
}

/** Field names flagged `sensitive` anywhere in the policy (used for log redaction). */
function sensitiveFields(policy) {
  const names = new Set();
  for (const fields of Object.values(policy.sources)) {
    for (const [name, type] of Object.entries(fields)) if (type.sensitive) names.add(name);
  }
  return names;
}

module.exports = { t, definePolicy, applyPolicy, sensitiveFields };
