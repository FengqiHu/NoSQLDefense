'use strict';

const mongoose = require('mongoose');

/**
 * Models are registered per connection so that the four configurations can
 * run side by side in one process, each against its own database.
 *
 * NOTE: passwords are stored in plain text on purpose. This is a lab
 * application whose vulnerable baseline reproduces the classic
 * `findOne({ email, password })` login. Real applications must hash
 * passwords (and hashing alone does not prevent operator injection into
 * other fields).
 */
function registerModels(conn) {
  const userSchema = new mongoose.Schema(
    {
      email: { type: String, required: true, unique: true },
      password: { type: String, required: true },
      displayName: { type: String, maxlength: 80 },
      bio: { type: String, maxlength: 1000 },
      role: { type: String, enum: ['user', 'admin'], default: 'user' },
      active: { type: Boolean, default: true },
      address: { city: String, zip: String },
    },
    { strict: true, strictQuery: true },
  );

  const productSchema = new mongoose.Schema(
    {
      name: { type: String, required: true },
      category: { type: String, required: true },
      price: { type: Number, required: true },
      costPrice: Number, // internal, never returned
      hidden: { type: Boolean, default: false }, // unreleased items
    },
    { strict: true, strictQuery: true },
  );

  const sessionSchema = new mongoose.Schema({
    token: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, required: true },
    createdAt: { type: Date, default: Date.now },
  });

  // Request-shaped schemas used only by the "schema-only" configuration to
  // validate/cast incoming parameters with Mongoose (never persisted).
  const noCollection = { autoCreate: false, autoIndex: false, _id: false, strict: true };
  const productSearchInput = new mongoose.Schema(
    { keyword: String, category: String, minPrice: Number, maxPrice: Number, sort: String, page: Number, limit: Number },
    noCollection,
  );
  const adminSearchInput = new mongoose.Schema({ nameContains: String, filter: String, page: Number }, noCollection);

  return {
    User: conn.model('User', userSchema),
    Product: conn.model('Product', productSchema),
    Session: conn.model('Session', sessionSchema),
    ProductSearchInput: conn.model('ProductSearchInput', productSearchInput),
    AdminSearchInput: conn.model('AdminSearchInput', adminSearchInput),
  };
}

module.exports = { registerModels };
