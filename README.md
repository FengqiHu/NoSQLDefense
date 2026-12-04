# Schema-aware NoSQL Query Firewall

Alex Chen · Louis Hu · Tianao Song — Web Security final project

This is a reusable Express middleware that stops NoSQL injection in MongoDB applications. The repository also contains a small shop API that runs in **five configurations**, so the defense can be measured against several alternatives:

| Mode | What it is |
|---|---|
| `vulnerable` | Baseline. Request values go straight into MongoDB filters and updates through the raw driver. |
| `blacklist`  | The same handlers behind an `express-mongo-sanitize`-style middleware that strips `$` and `.` keys. |
| `schema`     | Framework-level schema validation only. Every input is cast through a Mongoose schema (`Model.castObject`), with `strict`/`strictQuery` on. |
| `sanitizeFilter` | The vulnerable handlers run through Mongoose model queries with Mongoose `sanitizeFilter` enabled. |
| `firewall`   | **Our layered Query Firewall.** |

## Results at a glance

From `npm run evaluate` (full tables in [results/RESULTS.md](results/RESULTS.md)):

| Configuration | Attacks defended (of 17) | Legitimate requests served (of 16) | Median latency vs baseline |
|---|---|---|---|
| Vulnerable baseline | 0 (0%) | 13 (81%) | — |
| Blacklist sanitization | 7 (41%) | 13 (81%) | ≈ 0 ms |
| Schema validation only | 8 (47%) | 13 (81%) | +0.03 ms |
| Mongoose `sanitizeFilter` | 9 (53%) | 12 (75%) | +0.006 ms |
| **Layered Query Firewall** | **17 (100%)** | **16 (100%)** | **+0.106 ms** |

- **Blacklist** stops operator objects such as `{"$ne": null}`. It misses mass assignment (`role: "admin"`), regex abuse, `$where` built by string concatenation, and operators hidden inside JSON-encoded parameters, because a sanitizer cannot see inside a string.
- **Schema-only** stops operator objects in fields typed as String or Number. It cannot tell which *valid* schema fields an endpoint should accept (`role`, `active`), or how a well-typed string is used later (regex, `$where`, sort key).
- **Mongoose `sanitizeFilter`** blocks several operator-injection cases, including the login operators and operators inside the JSON-encoded admin filter. It does not enforce the product-search policy, cap pagination, make search text literal, or prevent mass assignment and update-operator injection in this corpus. The `sanitizeFilter` mode enables selector sanitization on Mongoose model queries while retaining the deliberately vulnerable handlers.
- **Firewall** blocks or neutralizes all 17 attacks. It also fixes 3 functional bugs that every other mode has: searching for `C++ Primer` or `[Large]` returns wrong results when the text is treated as a regex, and searching for the name `O'Brien` crashes the `$where` clause.
- **Cost:** validation takes about 1 µs per request (micro-benchmark), and the firewall added 0.106 ms median per request end to end in this run on localhost. Each endpoint policy is 7–14 lines.

## Architecture

```
request ──► Layer 1: structuralGuard  (every request)
              rejects $-keys, dotted keys, __proto__/constructor, deep/wide/huge input
        ──► Layer 2: guard(policy)    (per endpoint)
              allow-list of fields + types + ranges/enums/patterns
              unknown field → UNEXPECTED_FIELD, wrong type → INVALID_TYPE, ...
              output: req.valid = fresh, frozen object of validated primitives
        ──► handler builds the query with q.*  ──► Layer 3: assertSafeQuery
              $eq-wrapped values, escaped regex, server-side sort map,
              capped pagination; $where/$function/$expr never allowed
        ──► MongoDB
rejections ──► AuditLogger (reason code + path, never raw values) ──► 400 {code, requestId}
```

| File | Role |
|---|---|
| [src/firewall/structural.js](src/firewall/structural.js) | Layer 1: recursive structural validation |
| [src/firewall/policy.js](src/firewall/policy.js) | Layer 2: policy DSL (`t.string`, `t.int`, `t.enum`, `t.object`, `t.array`, `t.json`, …) and validator |
| [src/firewall/query.js](src/firewall/query.js) | Layer 3: safe query builders (`q`) and `assertSafeQuery` |
| [src/firewall/audit.js](src/firewall/audit.js) | Audit log with reason codes (JSON lines and an in-memory summary) |
| [src/firewall/middleware.js](src/firewall/middleware.js) | Express glue: `structuralGuard`, `guard`, `errorHandler` |
| [src/app/policies.js](src/app/policies.js) | The shop's endpoint policies |
| [src/app/routes/](src/app/routes/) | Route handlers: `naive.js` (vulnerable and blacklist), `schemaOnly.js`, `sanitizeFilter.js`, `firewall.js` |
| [src/eval/corpus.js](src/eval/corpus.js) | 17 attacks and 16 legitimate requests, each with an oracle |
| [scripts/evaluate.js](scripts/evaluate.js) | Comparison: blocking, false positives, latency, micro-benchmark, lines of code |

### Reason codes

| Layer | Codes |
|---|---|
| 1 | `DISALLOWED_OPERATOR`, `DOTTED_KEY`, `FORBIDDEN_KEY`, `MAX_DEPTH_EXCEEDED`, `TOO_MANY_KEYS`, `ARRAY_TOO_LARGE`, `VALUE_TOO_LONG`, `NON_PLAIN_OBJECT` |
| 2 | `UNEXPECTED_FIELD`, `MISSING_FIELD`, `INVALID_TYPE`, `INVALID_VALUE`, `UNEXPECTED_SOURCE`, `MALFORMED_JSON` |
| 3 | `UNSAFE_QUERY` |

## Using the firewall in an endpoint

```js
const { t, definePolicy, guard, q, assertSafeQuery, structuralGuard, errorHandler, AuditLogger } = require('./src/firewall');

const logger = new AuditLogger({ file: 'logs/security.log' });
app.use(structuralGuard({ logger }));                   // Layer 1 for everything

const productSearch = definePolicy({
  name: 'products.search',
  query: {
    keyword:  t.string({ optional: true, maxLength: 64 }),
    category: t.enum(['books', 'home', 'electronics'], { optional: true }),
    minPrice: t.number({ optional: true, min: 0 }),
    sort:     t.enum(['price_asc', 'name'], { optional: true }),
    page:     t.int({ default: 1, min: 1, max: 1000 }),
    limit:    t.int({ default: 10, min: 1, max: 50 }),
  },
});

app.get('/api/products', guard(productSearch, { logger }), async (req, res) => {
  const { keyword, category, minPrice, sort, page, limit } = req.valid.query;   // never req.query
  const filter = assertSafeQuery(q.filter({
    hidden: false,
    category,                                        // becomes { $eq: 'books' }
    name: keyword ? q.contains(keyword) : undefined, // escaped, literal substring match
    price: q.range({ min: minPrice }),
  }));
  const { skip, limit: lim } = q.paginate(page, limit, { maxLimit: 50 });
  res.json(await Product.find(filter).sort(q.sort(sort ?? 'name', SORTS)).skip(skip).limit(lim));
});

app.use(errorHandler({ logger }));                     // Layer-3 violations → logged 400
```

A source the policy does not declare must be empty. For example, a body-only login endpoint rejects any query string with `UNEXPECTED_SOURCE`. Query-string and route-param values are converted from strings to numbers or booleans. Body values are not, because JSON already carries types. `t.json(inner)` decodes a JSON string parameter, runs Layer 1 on it again, and validates it against `inner`. This is how the admin dashboard's `?filter={...}` keeps working without becoming an injection channel.

## Running it

Requirements: Node ≥ 20 and a local MongoDB at `mongodb://127.0.0.1:27017`. Set `MONGO_URL` to use another address, or start one with `docker run -p 27017:27017 mongo:8`.

```bash
npm install
```

```bash
npm test
```

```bash
npm run evaluate
```

```bash
npm start
```

- `npm test` runs 16 unit tests for the firewall, plus 5 end-to-end checks that run all 17 attack and 16 legitimate-request cases against all five modes.
- `npm run evaluate` regenerates `results/RESULTS.md` and `results/results.json`.
- `npm start` starts the lab at http://127.0.0.1:3000, with all five modes mounted side by side.

`npm start` serves an interactive **attack matrix** at http://127.0.0.1:3000/. Click any cell to run that case against that mode and see the exact request and response. "Run every case" fills the whole table. The panel on the right shows the firewall's live security log. Each mode's API lives at `/<mode>/api/...`, for example:

```bash
curl -s localhost:3000/vulnerable/api/login -H 'content-type: application/json' -d '{"email":"admin@shop.test","password":{"$ne":null}}'
```

```bash
curl -s localhost:3000/firewall/api/login -H 'content-type: application/json' -d '{"email":"admin@shop.test","password":{"$ne":null}}'
```

The first command logs in as admin. The second returns `400 {"code":"DISALLOWED_OPERATOR","path":"body.password.$ne",...}`.

Each mode uses its own database (`nosqlfw_<mode>`), which is reseeded on start and before every corpus case. Tests and the evaluation use separate `nosqlfw_test_*` / `nosqlfw_eval_*` databases and drop them afterwards.

## Threat model and evaluation method

- **Attacker:** any HTTP client. Admin-endpoint attacks (A1–A3) assume an admin session. That can come from an insider or a stolen session, or from chaining L1, which gives the attacker an admin session on the baseline.
- **Oracles:** every attack has an oracle that checks whether the attack achieved its goal. Examples: an admin session was issued, `role` became `admin`, results were filtered by a secret, results were ordered by a hidden field, or the endpoint crashed. The tests check that every attack is confirmed `EXPLOITED` against the baseline, so a "blocked" result elsewhere is real and not a broken payload.
- **Outcomes:** `BLOCKED` (rejected with 4xx), `NEUTRALIZED` (accepted, no effect), `EXPLOITED`, `ERROR` (5xx). Both `BLOCKED` and `NEUTRALIZED` count as defended.
- **Latency:** requests are sent one after another over localhost. The modes are sampled round-robin in a rotating order, so warm-up affects each mode equally. The firewall handlers use Mongoose models while the baseline uses the raw driver, so part of the 0.06 ms comes from Mongoose rather than from validation (validation alone is about 1 µs).

## Limitations

- Policies are only as good as the developer writes them. The firewall makes the safe path the default (undeclared fields are rejected and handlers read only `req.valid`), but a handler could still read `req.body` directly. Layer 3's `assertSafeQuery` is the backstop for queries built that way.
- The lab stores passwords in plain text so that the classic `findOne({ email, password })` bypass can be reproduced. Real applications must hash passwords. Hashing does not remove injection risk in other fields.
- Only MongoDB query and update documents are covered. Aggregation pipelines would need their own builder.
- The lab is intentionally vulnerable and binds to `127.0.0.1` only.
