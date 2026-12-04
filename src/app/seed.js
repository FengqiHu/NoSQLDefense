'use strict';

/** Lab fixture data. These credentials exist only in the local test database. */
const USERS = [
  { email: 'admin@shop.test', password: 'Adm1n-Secret!', displayName: 'Grace Admin', role: 'admin', active: true, address: { city: 'Baltimore', zip: '21218' } },
  { email: 'alice@shop.test', password: 'alice-pass-123', displayName: 'Alice Liddell', role: 'user', active: true, address: { city: 'Boston', zip: '02115' } },
  { email: 'bob.obrien+shop@example.test', password: 'b0b-pass-456', displayName: "Bob O'Brien", role: 'user', active: true },
  { email: 'carol@shop.test', password: 'carol-pass-789', displayName: 'Carol Danvers', role: 'user', active: false },
];

const PRODUCTS = [
  { name: 'C++ Primer', category: 'books', price: 49.99, costPrice: 40 },
  { name: 'Clean Code', category: 'books', price: 37.5, costPrice: 8 },
  { name: 'The Pragmatic Programmer', category: 'books', price: 42, costPrice: 30 },
  { name: 'Web Security Handbook', category: 'books', price: 55, costPrice: 12 },
  { name: 'Desk Lamp (LED)', category: 'home', price: 24.99, costPrice: 20 },
  { name: 'Ergonomic Chair', category: 'home', price: 189, costPrice: 60 },
  { name: 'Standing Desk', category: 'home', price: 349, costPrice: 300 },
  { name: 'Coffee Mug [Large]', category: 'home', price: 12, costPrice: 5 },
  { name: 'USB-C Hub', category: 'electronics', price: 29.99, costPrice: 25 },
  { name: 'Noise Cancelling Headphones', category: 'electronics', price: 229, costPrice: 90 },
  { name: 'Mechanical Keyboard', category: 'electronics', price: 99, costPrice: 70 },
  { name: 'Wireless Mouse', category: 'electronics', price: 19.99, costPrice: 15 },
  { name: '4K Monitor', category: 'electronics', price: 299, costPrice: 280 },
  { name: 'Prototype X (unreleased)', category: 'electronics', price: 999, costPrice: 700, hidden: true },
  { name: 'Internal Test SKU', category: 'home', price: 1, costPrice: 1, hidden: true },
];

async function seed(models) {
  await Promise.all([models.User.deleteMany({}), models.Product.deleteMany({}), models.Session.deleteMany({})]);
  await models.User.insertMany(USERS);
  await models.Product.insertMany(PRODUCTS);
}

module.exports = { seed, USERS, PRODUCTS };
