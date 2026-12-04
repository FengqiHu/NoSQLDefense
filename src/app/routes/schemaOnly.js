'use strict';

/**
 * "Framework-level schema validation only" configuration.
 *
 * Every input is cast through a Mongoose schema before use (Model.castObject),
 * and queries go through Mongoose models with strict / strictQuery enabled.
 * This stops operator objects in fields typed as String/Number, but it does
 * not know which fields an endpoint should accept, what a value means, or how
 * it ends up in a query.
 */

const express = require('express');
const { issueSession, authenticate, requireAdmin, publicUser } = require('../auth');

const SORTS = { price_asc: { price: 1 }, price_desc: { price: -1 }, name: { name: 1 } };

function castOr400(Model, input, res) {
  try {
    return Model.castObject(input || {});
  } catch (err) {
    res.status(400).json({ error: 'VALIDATION_ERROR', message: err.message.slice(0, 200) });
    return null;
  }
}

function schemaOnlyRoutes(models) {
  const router = express.Router();
  const { User, Product } = models;

  router.post('/login', async (req, res) => {
    const input = castOr400(User, req.body, res);
    if (!input) return;
    if (!input.email || !input.password) return res.status(400).json({ error: 'VALIDATION_ERROR' });
    const user = await User.findOne({ email: input.email, password: input.password, active: true }).lean();
    if (!user) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });
    res.json({ token: await issueSession(models, user), user: publicUser(user) });
  });

  router.get('/products', async (req, res) => {
    const input = castOr400(models.ProductSearchInput, req.query, res);
    if (!input) return;
    const { keyword, category, minPrice, maxPrice, sort, page = 1, limit = 10 } = input;
    const filter = { hidden: false };
    if (keyword) filter.name = { $regex: keyword, $options: 'i' };
    if (category) filter.category = category;
    if (minPrice !== undefined || maxPrice !== undefined) {
      filter.price = {};
      if (minPrice !== undefined) filter.price.$gte = minPrice;
      if (maxPrice !== undefined) filter.price.$lte = maxPrice;
    }
    const query = Product.find(filter).select('name category price -_id').skip((page - 1) * limit).limit(limit).lean();
    if (sort) query.sort(SORTS[sort] || sort);
    res.json({ items: await query, meta: { page, limit } });
  });

  const auth = authenticate(models);

  router.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

  router.put('/profile', auth, async (req, res) => {
    const update = castOr400(User, req.body, res);
    if (!update) return;
    await User.updateOne({ _id: req.user._id }, update, { runValidators: true });
    res.json(publicUser(await User.findById(req.user._id).lean()));
  });

  router.get('/admin/users', auth, requireAdmin, async (req, res) => {
    const input = castOr400(models.AdminSearchInput, req.query, res);
    if (!input) return;
    let query = {};
    if (input.filter) {
      try {
        query = JSON.parse(input.filter);
      } catch {
        return res.status(400).json({ error: 'VALIDATION_ERROR' });
      }
    }
    if (input.nameContains) {
      query.$where = `this.displayName.toLowerCase().indexOf('${input.nameContains}'.toLowerCase()) !== -1`;
    }
    const list = await User.find(query).select('-password').limit(50).lean();
    res.json({ items: list.map(publicUser) });
  });

  return router;
}

module.exports = { schemaOnlyRoutes };
