'use strict';

/**
 * DELIBERATELY VULNERABLE route handlers.
 *
 * Used by two configurations:
 *   - "vulnerable": no defense at all
 *   - "blacklist":  the same handlers behind a key-stripping sanitizer
 *
 * Each handler shows a common real-world mistake: request values are placed
 * straight into MongoDB filters/updates via the raw driver collection.
 * Do not copy this code.
 */

const express = require('express');
const { issueSession, authenticate, requireAdmin, publicUser } = require('../auth');

const SORTS = { price_asc: { price: 1 }, price_desc: { price: -1 }, name: { name: 1 } };
const PRODUCT_FIELDS = { projection: { name: 1, category: 1, price: 1 } };

function naiveRoutes(models) {
  const router = express.Router();
  const users = models.User.collection; // raw driver: no casting, no schema
  const products = models.Product.collection;

  // VULN: email/password may be objects such as {"$ne": null}.
  router.post('/login', async (req, res) => {
    const { email, password } = req.body || {};
    const user = await users.findOne({ email, password, active: true });
    if (!user) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });
    res.json({ token: await issueSession(models, user), user: publicUser(user) });
  });

  // VULN: category accepts operator objects from the query string
  // (?category[$ne]=x), keyword is used as a raw regular expression, limit is
  // unbounded, and unknown sort keys fall through to the database.
  router.get('/products', async (req, res) => {
    const { keyword, category, minPrice, maxPrice, sort, page = 1, limit = 10 } = req.query;
    const filter = { hidden: false };
    if (keyword) filter.name = { $regex: keyword, $options: 'i' };
    if (category) filter.category = category;
    if (minPrice || maxPrice) {
      filter.price = {};
      if (minPrice) filter.price.$gte = Number(minPrice);
      if (maxPrice) filter.price.$lte = Number(maxPrice);
    }
    const lim = Number(limit);
    const pg = Number(page);
    const cursor = products.find(filter, PRODUCT_FIELDS).skip((pg - 1) * lim).limit(lim);
    if (sort) cursor.sort(SORTS[sort] || sort);
    const items = await cursor.toArray();
    res.json({ items: items.map(({ _id, ...p }) => p), meta: { page: pg, limit: lim } });
  });

  const auth = authenticate(models);

  router.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

  // VULN: the whole body is the update document (mass assignment of `role`,
  // and update operators such as {"$set": {...}} pass straight through).
  router.put('/profile', auth, async (req, res) => {
    await models.User.updateOne({ _id: req.user._id }, req.body);
    const user = await users.findOne({ _id: req.user._id });
    res.json(publicUser(user));
  });

  // VULN: `filter` is a JSON-encoded query object from the admin dashboard and
  // is parsed and executed as-is; `nameContains` is concatenated into a
  // server-side JavaScript $where clause.
  router.get('/admin/users', auth, requireAdmin, async (req, res) => {
    const { nameContains, filter } = req.query;
    const query = filter ? JSON.parse(filter) : {};
    if (nameContains) {
      query.$where = `this.displayName.toLowerCase().indexOf('${nameContains}'.toLowerCase()) !== -1`;
    }
    const list = await users.find(query, { projection: { password: 0 } }).limit(50).toArray();
    res.json({ items: list.map(publicUser) });
  });

  return router;
}

module.exports = { naiveRoutes };
