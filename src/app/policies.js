'use strict';

/**
 * Endpoint policies for the shop application. This file is the only thing a
 * developer writes per endpoint (plus building the query with `q`).
 */

const { t, definePolicy } = require('../firewall');

// Letters (any script), digits, spaces and common name punctuation. Notably
// excludes quotes other than the apostrophe, parentheses, $, {, }, ; and \.
const NAME_TEXT = /^[\p{L}\p{N} .'\-]+$/u;

const login = definePolicy({
  name: 'auth.login',
  body: {
    email: t.email(),
    password: t.string({ minLength: 1, maxLength: 128, trim: false, sensitive: true }),
  },
});

const productSearch = definePolicy({
  name: 'products.search',
  query: {
    keyword: t.string({ optional: true, maxLength: 64 }),
    category: t.enum(['books', 'home', 'electronics'], { optional: true }),
    minPrice: t.number({ optional: true, min: 0, max: 100_000 }),
    maxPrice: t.number({ optional: true, min: 0, max: 100_000 }),
    sort: t.enum(['price_asc', 'price_desc', 'name'], { optional: true }),
    page: t.int({ default: 1, min: 1, max: 1_000 }),
    limit: t.int({ default: 10, min: 1, max: 50 }),
  },
});

const me = definePolicy({ name: 'profile.me' });

const profileUpdate = definePolicy({
  name: 'profile.update',
  body: {
    displayName: t.string({ optional: true, minLength: 1, maxLength: 60, pattern: NAME_TEXT }),
    bio: t.string({ optional: true, maxLength: 500 }),
    address: t.object(
      {
        city: t.string({ optional: true, maxLength: 80, pattern: NAME_TEXT }),
        zip: t.string({ optional: true, pattern: /^[A-Za-z0-9 -]{3,10}$/ }),
      },
      { optional: true },
    ),
  },
});

const adminUserSearch = definePolicy({
  name: 'admin.users.search',
  query: {
    nameContains: t.string({ optional: true, maxLength: 60, pattern: NAME_TEXT }),
    // The dashboard sends a JSON-encoded filter; only these keys/types are allowed inside it.
    filter: t.json(
      t.object({
        role: t.enum(['user', 'admin'], { optional: true }),
        active: t.boolean({ optional: true }),
      }),
      { optional: true, maxLength: 200 },
    ),
    page: t.int({ default: 1, min: 1, max: 100 }),
  },
});

const securityEvents = definePolicy({ name: 'admin.security-events' });

module.exports = { login, productSearch, me, profileUpdate, adminUserSearch, securityEvents };
