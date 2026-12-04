'use strict';

/**
 * Layer 3: safe query construction.
 *
 * Route handlers build MongoDB filters with these helpers from values that
 * already passed the policy. Every helper refuses non-primitive input, wraps
 * equality in an explicit $eq, escapes regular expressions, and only emits
 * operators from a small allow-list. `assertSafeQuery` re-checks the final
 * filter right before it is sent to the database, so a developer mistake
 * (forwarding req.body, string-building a $where) fails closed.
 */

const { ReasonCodes, FirewallError, joinPath, typeName } = require('./errors');
const { isPlainObject } = require('./structural');

/** Operators our builders emit. $where, $function, $expr, $accumulator are never allowed. */
const SAFE_OPERATORS = new Set(['$eq', '$ne', '$in', '$nin', '$gt', '$gte', '$lt', '$lte', '$regex', '$options', '$and', '$or', '$exists']);
const SAFE_UPDATE_OPERATORS = new Set(['$set', '$unset']);
const ALWAYS_FORBIDDEN = new Set(['$where', '$function', '$accumulator', '$expr', '$jsonSchema', '$text']);

function isPrimitive(value) {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value) || value instanceof Date;
}

function requirePrimitive(value, what) {
  if (!isPrimitive(value)) {
    throw new FirewallError(ReasonCodes.UNSAFE_QUERY, what, `query builders accept only primitive values, received ${typeName(value)}`);
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new FirewallError(ReasonCodes.UNSAFE_QUERY, what, 'non-finite number');
  }
  return value;
}

/** Escapes every regular-expression metacharacter so user text is matched literally. */
function escapeRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
}

const q = {
  /** Exact match. `{ $eq: v }` keeps the value literal even if it were an object. */
  eq(value) {
    return { $eq: requirePrimitive(value, 'eq') };
  },

  ne(value) {
    return { $ne: requirePrimitive(value, 'ne') };
  },

  in(values) {
    if (!Array.isArray(values)) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, 'in', 'expected an array');
    return { $in: values.map((v, i) => requirePrimitive(v, `in[${i}]`)) };
  },

  /** Case-insensitive literal substring match (user text is escaped). */
  contains(text, { caseSensitive = false } = {}) {
    const pattern = escapeRegex(requirePrimitive(text, 'contains'));
    return caseSensitive ? { $regex: pattern } : { $regex: pattern, $options: 'i' };
  },

  /** Literal prefix match; anchored prefixes can use an index. */
  startsWith(text, { caseSensitive = false } = {}) {
    const pattern = `^${escapeRegex(requirePrimitive(text, 'startsWith'))}`;
    return caseSensitive ? { $regex: pattern } : { $regex: pattern, $options: 'i' };
  },

  /** Numeric/date range; returns undefined if neither bound is set. */
  range({ min, max } = {}) {
    const out = {};
    if (min !== undefined) out.$gte = requirePrimitive(min, 'range.min');
    if (max !== undefined) out.$lte = requirePrimitive(max, 'range.max');
    return Object.keys(out).length ? out : undefined;
  },

  /**
   * Builds a filter from { field: condition } and drops undefined conditions.
   * Plain primitives are wrapped in $eq automatically.
   */
  filter(conditions) {
    const out = {};
    for (const [field, cond] of Object.entries(conditions)) {
      if (field.startsWith('$')) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, field, 'use q.and / q.or for logical operators');
      if (cond === undefined) continue;
      out[field] = isPrimitive(cond) ? q.eq(cond) : cond;
    }
    return out;
  },

  and(filters) {
    const list = filters.filter((f) => f && Object.keys(f).length);
    return list.length ? { $and: list } : {};
  },

  or(filters) {
    const list = filters.filter((f) => f && Object.keys(f).length);
    return list.length ? { $or: list } : {};
  },

  /** Maps a client-chosen sort key to a server-defined sort spec. */
  sort(key, allowed) {
    if (key === undefined) return undefined;
    if (!Object.prototype.hasOwnProperty.call(allowed, key)) {
      throw new FirewallError(ReasonCodes.UNSAFE_QUERY, 'sort', 'sort key not in allow-list');
    }
    return allowed[key];
  },

  /** Converts validated page/limit into skip/limit with a hard ceiling. */
  paginate(page = 1, limit = 10, { maxLimit = 50 } = {}) {
    const p = Math.max(1, Math.trunc(requirePrimitive(page, 'page')));
    const l = Math.min(maxLimit, Math.max(1, Math.trunc(requirePrimitive(limit, 'limit'))));
    return { skip: (p - 1) * l, limit: l };
  },

  /** `{ $set: {...} }` from a flat or nested object of validated primitives (nested keys become dotted paths). */
  set(values) {
    const flat = {};
    flatten(values, '', flat);
    if (!Object.keys(flat).length) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, 'set', 'nothing to update');
    return { $set: flat };
  },
};

function flatten(obj, prefix, out) {
  for (const [key, value] of Object.entries(obj)) {
    if (key.startsWith('$') || key.includes('.')) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, key, 'unsafe update key');
    const path = prefix ? `${prefix}.${key}` : key;
    if (value === undefined) continue;
    if (isPlainObject(value)) flatten(value, path, out);
    else if (Array.isArray(value)) out[path] = value.map((v, i) => requirePrimitive(v, `${path}[${i}]`));
    else out[path] = requirePrimitive(value, path);
  }
}

/**
 * Final gate before the database: walks a filter (or update document) and
 * throws unless every operator is on the allow-list and every leaf is a
 * primitive, RegExp-free value.
 */
function assertSafeQuery(query, { allowUpdate = false } = {}) {
  check(query, '', allowUpdate, 0);
  return query;
}

function check(node, path, allowUpdate, depth) {
  if (depth > 8) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, path, 'query nested too deeply');
  if (isPrimitive(node)) return;
  if (Array.isArray(node)) {
    node.forEach((v, i) => check(v, joinPath(path, i), allowUpdate, depth + 1));
    return;
  }
  if (!isPlainObject(node)) throw new FirewallError(ReasonCodes.UNSAFE_QUERY, path, `unexpected ${typeName(node)} in query`);
  for (const [key, value] of Object.entries(node)) {
    const keyPath = joinPath(path, key);
    if (key.startsWith('$')) {
      const allowed = SAFE_OPERATORS.has(key) || (allowUpdate && depth === 0 && SAFE_UPDATE_OPERATORS.has(key));
      if (ALWAYS_FORBIDDEN.has(key) || !allowed) {
        throw new FirewallError(ReasonCodes.UNSAFE_QUERY, keyPath, `operator ${key} is not allowed`);
      }
      if ((key === '$regex' || key === '$options') && typeof value !== 'string') {
        throw new FirewallError(ReasonCodes.UNSAFE_QUERY, keyPath, `${key} must be a string`);
      }
    }
    check(value, keyPath, allowUpdate, depth + 1);
  }
}

module.exports = { q, escapeRegex, assertSafeQuery, isPrimitive, SAFE_OPERATORS };
