# GraphQL — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-graphql.md for the full playbook.

## Entry points to check
- [ ] `/graphql`, `/api/graphql`, `/v1/graphql`, or any GQL-over-HTTP endpoint found in recon
- [ ] Introspection query (`__schema`) — if disabled, try field-suggestion-based enumeration instead
- [ ] Every mutation that accepts an ID (IDOR-via-mutation candidates)
- [ ] Batching support (array of queries in one POST) — DoS and auth-bypass-via-batching candidates
- [ ] Subscriptions (WebSocket-based) for missing per-message authorization
- [ ] Persisted-query hashes/operation names found in JS bundles — queryable directly

## Quick tests
- [ ] Field-suggestion enumeration if introspection is off (malformed field name → "did you mean X")
- [ ] Query-cost/depth bomb (deeply nested query) to check for missing complexity limiting
- [ ] Alias-based batching of the same sensitive query N times in one request (rate-limit bypass)
- [ ] Swap an ID argument in a query/mutation to another tenant's/user's resource
- [ ] Check whether field-level authorization matches object-level (can you select a field the UI
      never requests, like `internalNotes` or `isAdmin`, on your own object?)

## Red flags that mean "stop and go deep"
- [ ] Field-suggestion errors are enabled even with introspection disabled
- [ ] Any mutation accepts and acts on an ID with no server-side ownership check
- [ ] Error messages leak resolver internals, stack traces, or underlying DB error strings

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Introspection enabled but every sensitive field/mutation still independently enforces
  field-level authorization — schema visibility alone isn't a finding without a reachable bypass
- Batching "DoS" that the server actually caps via a query-complexity limit after a few requests

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

### Checklist additions
- [ ] Introspection bypass ladder when `__schema` is blocked: newline injection
      (`query {\n  __schema\n { queryType { name } } }`), fragment trick
      (`fragment f on __Schema {...} { ...f }`), `__type(name:"User")` instead of `__schema`,
      GET-method introspection (`?query={__schema{queryType{name}}}`), and over the
      WebSocket/subscription transport (often a different, unrestricted code path).
- [ ] Field-suggestion enumeration via `clairvoyance` when introspection is fully off — recovers
      ~80% of the schema (type/field/arg names) from "did you mean X?" errors alone.
- [ ] Fingerprint the engine first (`graphw00f`) — Hasura (auth bypass/remote schema injection),
      Apollo (depth issues on old versions), WPGraphQL (IDOR-heavy), Hot Chocolate .NET (SSRF in
      federation) each have distinct known-issue classes.
- [ ] `node(id:)` / global-relay-ID resolvers — base64-decoded `Type:id` is a classic IDOR
      factory: swap the encoded id across object *types*, not just across accounts.
- [ ] Dual-write surfaces: document every resource mutable via BOTH REST and GraphQL. Test
      ordering — REST revoke → GraphQL re-grant → does GraphQL state persist the stale privilege?
      (The GitHub `updateTeamsRepository`-after-REST-removal pattern.)
- [ ] Fintech/money targets: idempotency-key replay (same key twice → two distinct txn ids = not
      enforced), decimal/precision edge cases (`"0.001"`, `"9999999999999999.99"`, `"1e2"`,
      `"-50.00"`), asymmetric source/destination authz on transfer mutations (dest is checked,
      source ownership often isn't), nested field-level PII leaking through unrelated top-level
      queries (`transaction { counterparty { ssnLast4 } }`).
- [ ] Alias-batched race probe before escalating to parallel HTTP: N aliased calls to the same
      single-use mutation (`redeemCoupon`/`verifyOtp`) in one request first — only escalate to
      real parallel-HTTP single-packet attack (see race-condition.md) if the resolver is
      multi-threaded/DataLoader-batched; single-threaded resolvers serialize aliases and won't
      show the race this way.

### Technique / payload library
- Fragment-spread depth-limit bypass: `fragment F on User { repos { teams { members { ...F } } } }`
  increases effective nesting without tripping a naive depth counter.
- WAF bypass: `Content-Type: application/graphql` instead of `application/json` (some WAFs only
  filter the JSON content-type); comment-injection to break keyword matching
  (`{ __sch#comment\nema { queryType { name } } }`); aliased introspection
  (`{ s: __schema { t: types { n: name } } }`).
- Persisted-query / operation-whitelisting bypass: check whether the server falls back to ad-hoc
  queries when `extensions.persistedQuery` hash mismatches, and whether a non-whitelisted
  dev/staging/internal endpoint accepts raw queries.
- Negative-cost rate-limit bypass: `query { products(first:-100) { ... } }` — a query-cost
  calculator that doesn't floor at zero can have a negative `first` refill the leaky bucket
  (Shopify H1 #481518, 2019, $1,000).

### Confirmed-pattern catalog (disclosed reports — use to calibrate severity, don't cite as your own)
- Broken field-level authz on a `User` type exposing `email`, `backup_codes_hash`,
  `account_recovery_phone_number_verified_at`, `totp_enabled` to any authenticated user
  (H1 #489146, 2019, $20,000).
- Mutation IDOR on a brand-new LLM-conversation feature (`destroyLlmConversation`) shipped with no
  authorization decorator (H1 #2218334, 2023).
- Cross-tenant IDOR via Relay GID on a billing-document resolver that authorized the shop but not
  that the invoice belonged to it (Shopify H1 #2207248, 2024, $5,000).
- Cross-tenant IDOR on a mutation adding/modifying a co-founder on another merchant's Atlas
  application — scoped to "admin of some merchant," not "admin of the merchant owning this person"
  (Stripe H1 #1066203, 2020).
- SSRF via a `source` URL argument fed into a server-side HTTP client with no scheme/host allowlist
  (`allTicks(source:"http://169.254.169.254/latest/meta-data/")`, EXNESS H1 #1864188, 2023, $3,000).
- Unauthenticated `runnerUpdate` mutation missing a Maintainer-on-target-project check, letting any
  user bind a malicious CI runner to a victim project (GitLab CVE-2023-2478, Critical, CVSS 9.6).
- `createAdminUser` mutation reachable unauthenticated after introspection-aided schema discovery —
  no per-field authorization directive (AS Watson, HackerOne blog write-up).

### FP traps (reinforcing existing section above)
- Introspection enabled + field-suggestion errors present is only an **enabler** — report the
  concrete reachable bypass it unlocked, not "schema is visible."
- A `101`/accepted subscription to another user's channel is not proof by itself — confirm you
  actually *receive* cross-user event data, with a planted marker.
- Reflection/health-equivalent surfaces (public catalog reads) being anonymous is often by design;
  the finding is the *sensitive* query/mutation that's also reachable without auth.

### Related writeups
- `cross-site-request-forgery-csrf-facebook-graphql-csrf.md` — CSRF reaching a GraphQL mutation
  endpoint (GraphQL doesn't imply CSRF-safe by default).
- `cross-site-request-forgery-csrf-sitewide-csrf-graphql.md` — sitewide CSRF chained through a
  GraphQL mutation that performed a state change without a token check.

### Trending additions -- 2026-11-09 -- web research

- **Alias/batching DoS math, quantified.** A single GraphQL request can carry many aliased
  operations, multiplying resolver work while still counting as ONE request against any
  per-request rate limiter — most rate limiters count HTTP requests, not GraphQL operations
  underneath. Rule of thumb cited across multiple 2026 writeups: ~500 aliases in one batched
  request can drive ~18,000,000 resolver invocations per hour through the same request-count
  budget. Use this to re-test OTP/login-attempt endpoints you previously wrote off as
  "rate-limited" — alias-batch the SAME sensitive mutation instead of sending N separate requests.
- **Nested-resolver authorization bypass, as an explicit required test step.** The recurring 2025-
  2026 root cause: authorization is implemented on specific resolvers (usually the root/parent
  type) without considering every PATH a field can be reached through — direct query, nested
  traversal through a different parent, a fragment spread, or an alias. Mandatory test: once a
  sensitive field/mutation is confirmed authorized when reached directly, re-test it reached
  NESTED through an unrelated parent type and through a fragment — a parent-authorized/child-open
  split is the actual bug, not a hypothetical.
- **Fresh parser-level DoS CVEs to check library version against:** Hot Chocolate (.NET) parser
  stack overflow on deeply-nested (~40KB) documents (CVE-2026-40324, uncatchable exception —
  crashes the process, not just the request); Apollo Router thread-pool exhaustion via recursive
  GraphQL fragment expansion during query planning (2025, unconfirmed CVE at time of writing —
  verify against the Apollo advisory before citing). Treat vendor-table CVE IDs for this class as
  unverified until cross-checked against the primary advisory/NVD.

### Sources
skills2/graphql-audit/SKILL.md, skills2/hunt-graphql/SKILL.md, skills2/hunt-fintech-graphql/SKILL.md,
skills2/web2-vuln-classes/SKILL.md (§10), writeups/index.md grep.
Trending section sources (web, accessed 2026-11-09):
- [GraphQL's Blind Spots: Introspection, Batching, and Nested Queries](https://axeploit.com/blog/graphql-s-blind-spots-why-introspection-batching-and-nested-queries-are-an-attacker-s-playground) — alias/batching math, nested-authz bypass pattern.
- [GraphQL API Vulnerabilities, Attacks & CVEs (2026)](https://www.stingrai.io/blog/graphql-api-vulnerabilities-and-common-attacks) — CVE table (verify each ID independently).

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: 1mirabbas.medium.com "IDOR Vulnerability In GraphQL Api On inmobi.com"
> (recovered via proxy fallback, full content). Cross-ref `memory/targets/idor.md`.

- **GraphQL mutations frequently pass object IDs explicitly as variables** — any
  authenticated edit/update mutation is worth testing by swapping the ID variable while
  keeping your own session token, even when you started out testing a completely
  different bug class (here: the author was testing for XSS on a profile-edit mutation
  and noticed the `userid` variable in the payload along the way).
- **"The ID isn't guessable" is a research question, not a reason to drop the finding.**
  When triage pushes back that an IDOR needs a known/enumerable ID, spend time (the
  author spent ~5 hours) methodically walking the app's other features for an
  ID-disclosure oracle. Here, a group/organization "invite by email" feature (no prior
  relationship needed) exposed the invited account's internal `userid` on the
  member-detail page once they joined — turning a dismissed IDOR into an accepted,
  chained finding.
- **Low-friction "invite/add member" and similar features are recurring ID-disclosure
  leak points** — test them specifically for leaking internal identifiers to the
  inviter, independent of any other bug class you're chasing.
- Manual, exploratory testing of a feature already being poked at for an unrelated class
  found a multi-step, business-logic-dependent chain across two separate features that a
  scanner likely would not.
