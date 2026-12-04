'use strict';

/**
 * Mongoose's built-in selector sanitization, applied to the same deliberately
 * vulnerable handlers as the baseline. Server-generated operator predicates
 * are marked trusted so legitimate regex and range searches keep working.
 */

const express = require('express');
const mongoose = require('mongoose');
const { issueSession, authenticate, requireAdmin, publicUser } = require('../auth');

const SORTS = { price_asc: { price: 1 }, price_desc: { price: -1 }, name: { name: 1 } };

function sanitizedFind(Model, filter, projection) {
  return Model.findOne(filter, projection).setOptions({ sanitizeFilter: true });
}

function sanitizedMany(Model, filter, projection) {
  return Model.find(filter, projection).setOptions({ sanitizeFilter: true });
}

function sanitizeFilterRoutes(models) {
  const router = express.Router();
  const { User, Product } = models;

  router.post('/login', async (req, res) => {
    const { email, password } = req.body || {};
    const user = await sanitizedFind(User, { email, password, active: true }).lean();
    if (!user) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });
    res.json({ token: await issueSession(models, user), user: publicUser(user) });
  });

  router.get('/products', async (req, res) => {
    const { keyword, category, minPrice, maxPrice, sort, page = 1, limit = 10 } = req.query;
    const filter = { hidden: false };
    if (keyword) filter.name = mongoose.trusted({ $regex: keyword, $options: 'i' });
    if (category) filter.category = category;
    if (minPrice || maxPrice) {
      filter.price = mongoose.trusted({
        ...(minPrice ? { $gte: Number(minPrice) } : {}),
        ...(maxPrice ? { $lte: Number(maxPrice) } : {}),
      });
    }
    const lim = Number(limit);
    const pg = Number(page);
    const query = sanitizedMany(Product, filter, { name: 1, category: 1, price: 1 })
      .skip((pg - 1) * lim)
      .limit(lim)
      .lean();
    if (sort) query.sort(SORTS[sort] || sort);
    const items = await query;
    res.json({ items, meta: { page: pg, limit: lim } });
  });

  const auth = authenticate(models);
  router.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

  router.put('/profile', auth, async (req, res) => {
    await User.updateOne(
      { _id: req.user._id },
      req.body,
      { sanitizeFilter: true },
    );
    res.json(publicUser(await User.findById(req.user._id).lean()));
  });

  router.get('/admin/users', auth, requireAdmin, async (req, res) => {
    const { nameContains, filter } = req.query;
    const query = filter ? JSON.parse(filter) : {};
    if (nameContains) {
      query.$where = `this.displayName.toLowerCase().indexOf('${nameContains}'.toLowerCase()) !== -1`;
    }
    const list = await sanitizedMany(User, query, { password: 0 }).limit(50).lean();
    res.json({ items: list.map(publicUser) });
  });

  return router;
}

module.exports = { sanitizeFilterRoutes };
