'use strict';

const crypto = require('node:crypto');

/**
 * Bearer-token sessions, identical in all four configurations so that the
 * comparison isolates the injection defense. Tokens arrive in a header (always
 * a string) and are matched with an explicit $eq.
 */

async function issueSession(models, user) {
  const token = crypto.randomBytes(32).toString('hex');
  await models.Session.create({ token, userId: user._id });
  return token;
}

function authenticate(models) {
  return async function auth(req, res, next) {
    const match = /^Bearer ([a-f0-9]{64})$/.exec(req.get('authorization') || '');
    if (!match) return res.status(401).json({ error: 'UNAUTHENTICATED' });
    const session = await models.Session.findOne({ token: { $eq: match[1] } }).lean();
    if (!session) return res.status(401).json({ error: 'UNAUTHENTICATED' });
    const user = await models.User.findById(session.userId).lean();
    if (!user || !user.active) return res.status(401).json({ error: 'UNAUTHENTICATED' });
    req.user = user;
    next();
  };
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'FORBIDDEN' });
  next();
}

function publicUser(u) {
  return {
    email: u.email,
    displayName: u.displayName,
    bio: u.bio ?? '',
    role: u.role,
    active: u.active,
    address: u.address ? { city: u.address.city, zip: u.address.zip } : undefined,
  };
}

module.exports = { issueSession, authenticate, requireAdmin, publicUser };
