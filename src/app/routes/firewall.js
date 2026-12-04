'use strict';

/**
 * Routes protected by the layered NoSQL Query Firewall.
 *
 *  1. structuralGuard (mounted app-wide in createApp) rejects $-keys, dotted
 *     keys, prototype keys and oversized/deep input on every request.
 *  2. guard(policy) validates each endpoint against its allow-list policy and
 *     exposes only validated values on req.valid.
 *  3. Handlers build fresh queries with `q` and check them with
 *     assertSafeQuery before they reach MongoDB. The raw request is never
 *     forwarded.
 */

const express = require('express');
const { guard, q, assertSafeQuery } = require('../../firewall');
const policies = require('../policies');
const { issueSession, authenticate, requireAdmin, publicUser } = require('../auth');

const SORTS = {
  price_asc: { price: 1, _id: 1 },
  price_desc: { price: -1, _id: 1 },
  name: { name: 1, _id: 1 },
};

function firewallRoutes(models, { logger }) {
  const router = express.Router();
  const { User, Product } = models;
  const protect = (policy) => guard(policy, { logger });
  const auth = authenticate(models);

  router.post('/login', protect(policies.login), async (req, res) => {
    const { email, password } = req.valid.body;
    const filter = assertSafeQuery(q.filter({ email, password, active: true }));
    const user = await User.findOne(filter).lean();
    if (!user) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });
    res.json({ token: await issueSession(models, user), user: publicUser(user) });
  });

  router.get('/products', protect(policies.productSearch), async (req, res) => {
    const { keyword, category, minPrice, maxPrice, sort, page, limit } = req.valid.query;
    const filter = assertSafeQuery(
      q.filter({
        hidden: false,
        category,
        name: keyword ? q.contains(keyword) : undefined,
        price: q.range({ min: minPrice, max: maxPrice }),
      }),
    );
    const { skip, limit: lim } = q.paginate(page, limit, { maxLimit: 50 });
    const items = await Product.find(filter)
      .select('name category price -_id')
      .sort(q.sort(sort ?? 'name', SORTS))
      .skip(skip)
      .limit(lim)
      .lean();
    res.json({ items, meta: { page, limit: lim } });
  });

  router.get('/me', protect(policies.me), auth, (req, res) => res.json(publicUser(req.user)));

  router.put('/profile', protect(policies.profileUpdate), auth, async (req, res) => {
    const { displayName, bio, address } = req.valid.body;
    if (displayName === undefined && bio === undefined && (!address || !Object.keys(address).length)) {
      return res.status(400).json({ error: 'NOTHING_TO_UPDATE' });
    }
    const update = assertSafeQuery(q.set({ displayName, bio, address }), { allowUpdate: true });
    await User.updateOne(q.filter({ _id: req.user._id.toString() }), update, { runValidators: true });
    res.json(publicUser(await User.findById(req.user._id).lean()));
  });

  router.get('/admin/users', protect(policies.adminUserSearch), auth, requireAdmin, async (req, res) => {
    const { nameContains, filter = {}, page } = req.valid.query;
    const query = assertSafeQuery(
      q.filter({
        role: filter.role,
        active: filter.active,
        displayName: nameContains ? q.contains(nameContains) : undefined,
      }),
    );
    const { skip, limit } = q.paginate(page, 50);
    const list = await User.find(query).select('-password').sort({ email: 1 }).skip(skip).limit(limit).lean();
    res.json({ items: list.map(publicUser) });
  });

  router.get('/admin/security-events', protect(policies.securityEvents), auth, requireAdmin, (req, res) => {
    res.json(logger.summary());
  });

  return router;
}

module.exports = { firewallRoutes };
