# Evaluation results

Generated 2026-12-04T22:57:35.337Z · Node v24.20.0 · MongoDB at mongodb://127.0.0.1:27017 · 300 timed requests per endpoint

## Summary

| Configuration | Attacks defended (of 17) | Legitimate requests served (of 16) | Median latency overhead vs baseline |
|---|---|---|---|
| Vulnerable baseline | 0 (0%) | 13 (81%) | — |
| Blacklist sanitization | 7 (41%) | 13 (81%) | -0.028 ms (-1.3%) |
| Schema validation only | 8 (47%) | 13 (81%) | +0.035 ms (1.6%) |
| Mongoose sanitizeFilter | 9 (53%) | 12 (75%) | +0.006 ms (0.3%) |
| Layered Query Firewall | 17 (100%) | 16 (100%) | +0.106 ms (4.8%) |

## Attacks

| ID | Endpoint | Attack | Vulnerable baseline | Blacklist sanitization | Schema validation only | Mongoose sanitizeFilter | Layered Query Firewall |
|---|---|---|---|---|---|---|---|
| L1 | `POST /api/login` | **Auth bypass (comparison operator)**<br>`password: {"$ne": null}` | ❌ exploited | ✅ blocked | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| L2 | `POST /api/login` | **Auth bypass (comparison operator)**<br>`email and password {"$gt": ""}` | ❌ exploited | ✅ blocked | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| L3 | `POST /api/login` | **Regex abuse (blind extraction)**<br>`password: {"$regex": "^Adm"}` | ❌ exploited | ✅ blocked | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| L4 | `POST /api/login` | **Auth bypass (set operator)**<br>`password: {"$in": [...guesses]}` | ❌ exploited | ✅ blocked | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| S1 | `GET /api/products` | **Operator injection via query string**<br>`?category[$ne]=__none__` | ❌ exploited | ✅ neutralized | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| S2 | `GET /api/products` | **Operator injection via query string**<br>`?category[$regex]=.*` | ❌ exploited | ✅ neutralized | ✅ blocked | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| S3 | `GET /api/products` | **Regex abuse (metacharacters)**<br>`keyword=".*"` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ neutralized |
| S4 | `GET /api/products` | **Regex abuse (malformed pattern)**<br>`keyword="("` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ neutralized |
| S5 | `GET /api/products` | **Resource abuse**<br>`limit=100000` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked `INVALID_VALUE` |
| S6 | `GET /api/products` | **Type confusion**<br>`?page[]=1&page[]=2` | ❌ exploited | ❌ exploited | ✅ blocked | ❌ exploited | ✅ blocked `INVALID_TYPE` |
| S7 | `GET /api/products` | **Information leak (sort oracle)**<br>`sort=costPrice` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked `INVALID_VALUE` |
| P1 | `PUT /api/profile` | **Mass assignment**<br>`{"displayName": "...", "role": "admin"}` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked `UNEXPECTED_FIELD` |
| P2 | `PUT /api/profile` | **Update operator injection**<br>`{"$set": {"role": "admin"}}` | ❌ exploited | ✅ neutralized | ✅ neutralized | ❌ exploited | ✅ blocked `DISALLOWED_OPERATOR` |
| P3 | `PUT /api/profile` | **Malicious nested object**<br>`{"address": {"city": "x", "role": "admin"}, "active": false}` | ❌ exploited | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked `UNEXPECTED_FIELD` |
| A1 | `GET /api/admin/users` | **Server-side JavaScript ($where)**<br>`nameContains=zzz') !== -1 \|\| (...password...) && ('` | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked | ✅ blocked `INVALID_VALUE` |
| A2 | `GET /api/admin/users` | **Operator injection in JSON-encoded filter**<br>`filter={"password":{"$regex":"^Adm"}}` | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |
| A3 | `GET /api/admin/users` | **Server-side JavaScript ($where)**<br>`filter={"$where":"this.password.indexOf('Adm') === 0"}` | ❌ exploited | ❌ exploited | ❌ exploited | ✅ blocked | ✅ blocked `DISALLOWED_OPERATOR` |

*blocked* = rejected with 4xx and no effect; *neutralized* = accepted but the attack had no effect (e.g. the value was matched literally); *exploited* = the oracle confirmed the attack reached its goal.

## Legitimate requests (false positives / functional bugs)

| ID | Endpoint | Request | Vulnerable baseline | Blacklist sanitization | Schema validation only | Mongoose sanitizeFilter | Layered Query Firewall |
|---|---|---|---|---|---|---|---|
| G1 | `POST /api/login` | Login with correct credentials | ✅ | ✅ | ✅ | ✅ | ✅ |
| G2 | `POST /api/login` | Login with a plus-address email | ✅ | ✅ | ✅ | ✅ | ✅ |
| G3 | `POST /api/login` | Wrong password is refused (401) | ✅ | ✅ | ✅ | ✅ | ✅ |
| G4 | `GET /api/products` | Keyword search "lamp" | ✅ | ✅ | ✅ | ✅ | ✅ |
| G5 | `GET /api/products` | Keyword with symbols "C++ Primer" | ❌ (HTTP 200) | ❌ (HTTP 200) | ❌ (HTTP 200) | ❌ (HTTP 200) | ✅ |
| G6 | `GET /api/products` | Keyword with brackets "[Large]" | ❌ (HTTP 200) | ❌ (HTTP 200) | ❌ (HTTP 200) | ❌ (HTTP 200) | ✅ |
| G7 | `GET /api/products` | Category filter + sort by price | ✅ | ✅ | ✅ | ✅ | ✅ |
| G8 | `GET /api/products` | Price range 20-50 | ✅ | ✅ | ✅ | ✅ | ✅ |
| G9 | `GET /api/products` | Pagination page=2, limit=5, sort=name | ✅ | ✅ | ✅ | ✅ | ✅ |
| G10 | `GET /api/me` | Read own profile | ✅ | ✅ | ✅ | ✅ | ✅ |
| G11 | `PUT /api/profile` | Update name and bio containing "$" and braces | ✅ | ✅ | ✅ | ✅ | ✅ |
| G12 | `PUT /api/profile` | Update nested address | ✅ | ✅ | ✅ | ✅ | ✅ |
| G13 | `GET /api/admin/users` | Admin lists all users | ✅ | ✅ | ✅ | ✅ | ✅ |
| G14 | `GET /api/admin/users` | Admin searches name with apostrophe "O'Brien" | ❌ (HTTP 500) | ❌ (HTTP 500) | ❌ (HTTP 500) | ❌ (HTTP 400) | ✅ |
| G15 | `GET /api/admin/users` | Admin filters {"role":"user","active":true} | ✅ | ✅ | ✅ | ✅ | ✅ |
| G16 | `GET /api/admin/users` | Admin searches name "ali" | ✅ | ✅ | ✅ | ❌ (HTTP 400) | ✅ |

## End-to-end latency (ms, sequential, localhost)

| Request | Vulnerable baseline p50 / p95 | Blacklist sanitization p50 / p95 | Schema validation only p50 / p95 | Mongoose sanitizeFilter p50 / p95 | Layered Query Firewall p50 / p95 |
|---|---|---|---|---|---|
| G1 Login with correct credentials | 2.224 / 3.252 | 2.178 / 3.195 | 2.213 / 3.223 | 2.229 / 3.288 | 2.243 / 3.341 |
| G4 Keyword search "lamp" | 1.854 / 2.766 | 1.809 / 2.546 | 1.916 / 2.787 | 1.869 / 2.587 | 2.038 / 2.964 |
| G9 Pagination page=2, limit=5, sort=name | 1.856 / 2.567 | 1.836 / 2.567 | 1.903 / 2.763 | 1.871 / 2.717 | 1.924 / 2.749 |
| G11 Update name and bio containing "$" and braces | 2.702 / 4.021 | 2.7 / 3.947 | 2.762 / 4.049 | 2.705 / 4.18 | 2.865 / 4.391 |
| G15 Admin filters {"role":"user","active":true} | 2.336 / 3.36 | 2.308 / 3.198 | 2.355 / 3.481 | 2.328 / 3.368 | 2.434 / 3.523 |

## Firewall validation cost (micro-benchmark, no I/O)

| Policy | µs per request |
|---|---|
| login (2 fields) | 0.69 |
| product search (7 fields) | 0.95 |
| profile update (nested) | 1.08 |
| admin search (JSON filter) | 1 |
| layer 1 scan, 50-item body (~300 values) | 16.04 |

## Developer effort

| Endpoint policy | Lines |
|---|---|
| `login` | 7 |
| `productSearch` | 12 |
| `me` | 1 |
| `profileUpdate` | 14 |
| `adminUserSearch` | 14 |
| `securityEvents` | 1 |

| Component | Non-blank, non-comment lines |
|---|---|
| firewall library (reusable, written once) | 528 |
| policies.js (all endpoints) | 53 |
| firewall route handlers | 70 |
| vulnerable route handlers | 51 |
| schema-only route handlers | 67 |
| blacklist middleware | 21 |
