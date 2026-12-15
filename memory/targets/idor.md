# Insecure Direct Object Reference (IDOR/BOLA) — per-class checklist

> Companion to `skills/idor.md` and the registry. Filled from confirmed findings
> and FPs; keep it current.

## Checklist

1. Enumerate object routes: /api/users/{id}, /orders/{id}, /files/{uuid}, etc.
2. Create a second account; cross-access objects with the other account's session.
3. Test both GET and state-changing methods (PUT/DELETE) on the same object.
4. Test id formats: sequential, GUID, base64-encoded id, hashed id.
5. Check list endpoints for missing filters (mass assignment of resources).
6. Verify authorization boundary: is the object owner-scoped or any-authenticated?

## Confirmed payloads / observations

- **`PUT /api/<Resource>/{id}` with authenticated other-user JWT** (Juice Shop
  2026-11-04, F10). GET endpoint had an ownership-check middleware returning
  `400 Malicious activity detected` on cross-user reads — but the matching
  PUT endpoint had no check, accepted the write, and silently reset the
  stored `UserId` to the attacker's id. Side-effect: victim lost read access
  to their own record. Mass-assigning `UserId` to a third id in the body was
  sanitized (snapped to attacker's own id), but ownership still transferred.
  Pattern worth probing: if a GET surface is clearly defended, run the same
  id through PUT / PATCH / DELETE — the defense is often read-only.
- **`/api/<Resource>/{id}` IDOR at the raw REST endpoint even when the
  `/rest/...` wrapper is defended** (Juice Shop F11 vs F6 at
  `/api/BasketItems/{id}` vs `/rest/basket/{bid}`). The front-door endpoint
  may enforce ownership, while the back-door raw resource endpoint does not.

## False-positive patterns

- Sequential ids returning identical shape for different users is NOT IDOR if the
  resource is public by design — confirm there is an authorization boundary.

## Evidence requirements

- Two requests from different accounts to the same object id (one denied path
  if exists, one successful cross-access), or documented absence of authz.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- ngalongc-bug-bounty-reference

> Distilled from writeups corpus -- 2026-11-05 (source: ngalongc-bug-bounty-reference)

Add to memory/targets/idor.md: (a) Password-reset state-token binding check -- confirm the token submitted at the FINAL step was issued to the victim's email, not generated in step 1 by the attacker. eBay-style `reqinput` tokens that only unlock on email click but accept attacker's value are a known class. (b) Hidden-field-name discovery via apps: strings/apktool the official Android/iOS app, `grep -E 'fields=|expand=|include='`, then try each field name against every id endpoint -- `payment_modules_options` was never public in docs. (c) FP trap: a 400 or `This content is no longer available` response may still indicate the cross-user attachment SUCCEEDED (Facebook delete-video bug) -- always verify the side effect on the victim object, not the HTTP body. (d) GET-defended / write-naked endpoints: juice-shop F10 (PUT) and Facebook video `name` (POST) both had the same shape -- read-middleware only. Promote this to a mandatory probe on every finding where GET returns 400/403. (e) Per-surface authorization: the SAME object (user email, video, order) rendered through different UI surfaces often has different privacy enforcement -- the dev-tools / admin / OAuth-roles / billing / invite-autocomplete pages are the usual leaks. (f) Array-of-ids rate-limit evasion: `param[1][0]=A&param[2][0]=B&...` lets you probe dozens of victims per request -- always try the bracket / JSON-array form before giving up on rate-limited enumeration. (g) `is_app_authorized` vs `is_user_authorized`: first-party mobile-app client tokens (app_id|client_token) are unprivileged in spec but often accepted on user-scoped reads; test every leaked token against a few `/users/<victim>/<sensitive-field>` paths. (h) When an opaque GUID looks random, register self, inspect the id format -- UUIDv1 leaks timestamp+MAC; sequential-hex is trivially enumerable; snowflake exposes creation time.

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Sources: skills2 `IDOR Vulnerability/`, `hunt-idor/SKILL.md`, `Api Authorization/`, `web2-vuln-classes/SKILL.md` §1+§13; writeups index entries #489-506 (ngalongc-bug-bounty-reference), #246 (devanshbatham).

Bypass-shape checklist to run on every object-ref endpoint that returns 401/403 on direct ID substitution before giving up:
- **HTTP method swap**: `GET /users/delete/{id}` → 403, `POST` same path → 200.
- **Path traversal on the ID itself**: `POST /users/delete/my_id` → 403, `POST /users/delete/my_id/../victim_id` → 200.
- **Content-Type swap**: same body, `application/xml` → `application/json` (or reverse) changes which validator runs.
- **Numeric/non-numeric ID swap**: if the app accepts both a hash and the underlying int (`GET /file?id=90djbkdbkdbd29dd` vs `GET /file?id=302`), the int form may skip the lookup-bound check.
- **Case-toggle on path segments for function-level access control**: `/admin/profile` → 401, `/Admin/profile` / `/ADMIN/profile` / `/adMin/profile` → 200 (case-sensitive route matching inconsistency).
- **Wildcard instead of ID**: `GET /api/users/*` sometimes returns the full collection where `GET /api/users/{id}` was individually authorized.
- **Add the missing param**: if the baseline endpoint has no `user_id`/`account_id` at all, try adding it — authorization middleware often only fires when the param is *present and mismatched*, not when absent (`GET /api_v1/messages` → 200 generic; `?user_id=victim_uuid` → 200 victim data, no check at all).
- **HTTP Parameter Pollution for ID checks**: `?user_id=attacker_id&user_id=victim_id` AND the reverse order — frameworks differ on which duplicate they bind.
- **JSON body wrapping**: plain `{"userid":123}` rejected → wrap as array `{"userid":[123]}`, nested object `{"userid":{"userid":123}}`, or duplicate key `{"userid":1234,"userid":2542}` (parser takes last-wins in most JSON libs, first-wins in some — try both orders).
- **File-extension suffix on the ID**: `GET /user_data/2341` → 401, `/user_data/2341.json` / `.xml` / `.config` / `.txt` → 200 (static-file handler mounted alongside the authenticated route, served without going through auth middleware).
- **Stale API version**: `/v3/users_data/1234` → 401 (patched), `/v1/users_data/1234` → 200 (old version never got the authz fix — check JS bundles for old version strings still being called).
- **GraphQL node() traversal**: Relay-style global IDs (`gid://shopify/Customer/<n>` or base64 `type:id`) — the top-level `node(id:)` resolver authenticates the caller, but nested relations (`... on Customer { orders { paymentMethods { cardLast4 } } }`) often skip re-checking ownership of the resolved object. Decode the base64, increment the numeric part, re-encode, replay.

Real-world confirmed shapes worth re-testing on every target (from writeups #489-506):
- **Uber — `paymentProfileUuid` swap when booking a trip** → free rides (client-trusted payment-profile reference, not re-validated against the authenticated rider).
- **Uber — change any user's password** via an IDOR on the password-reset-confirm step (token/recipient mismatch class, see Chain 1 below).
- **Vimeo — private video disclosure via Authorization-header manipulation**, and a separate **download password-protected/restricted videos** bug — same app, two independent IDOR surfaces on the same media-object type (always test ALL verbs/actions on an object, not just the one that first looked interesting).
- **Facebook — delete video / change description without `publish_actions` permission** — permission-scope bypass via IDOR on the mutation, not the read.
- **Mass Assignment chained with IDOR → admin escalation** (writeup #506) — the two bug classes are frequently the SAME endpoint: an IDOR that also accepts extra body fields. Always re-send the cross-user object request with extra speculative fields (`role`, `isAdmin`, `permissions`) even after the base IDOR is confirmed.

FP trap reinforcement: a 403/404 on the "obvious" verb does not clear the object — see 403-bypass.md and api-authorization.md for the full bypass ladder to run before marking an object as protected.

Cross-refs: `memory/targets/api-authorization.md` (BOLA/BFLA core), `memory/targets/mass-assignment.md`, `memory/targets/403-bypass.md`, `memory/targets/account-takeover.md` (Chain 1).

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Sources: makiuto.github.io "How I Found IDORs That Shouldn't Exist" (blogs);
> 1mirabbas.medium.com GraphQL IDOR on inmobi.com (medium) — see also `memory/targets/graphql.md`.

**Mindset: a 403/401 is a diagnosis, not a stop sign.** It tells you an authz check
exists somewhere in the call chain; the job is finding the one sibling code path
(different route, API version, param location, encoding) where that same check was
never wired up. Run a fixed escalation ladder — low-noise first, noisy last — rather
than randomly flipping IDs:
1. Trailing slash / path normalization (`/api/user/5` vs `/api/user/5/`).
2. Double slashes / dot-segments (`//`, `/./`).
3. API version downgrade (`/v1/` vs `/v2/` — older version may predate an added check).
4. Sibling/subpath endpoints for the same object (`/profile`, `/details`, `/summary`).
5. Multi-ID / filter params (comma lists, `where=`, array params) that skip per-item checks.
6. Query param vs path param for the same resource.
7. Type confusion (quoted vs unquoted numeric, ID moved from URL into JSON body).
8. Alternate numeric formats (leading zeros, hex) that normalize to the same object.
9. Null/control-byte injection (`%00`) exploiting inconsistent truncation across layers.
10. Header-based bypass (`X-Original-URL`, `X-Forwarded-For`) — noisiest, check program policy first.
11. **Encoded-space trick** (`%20` inserted around the ID value) — flagged by the author as the single
    highest-yield technique across targets: one layer (proxy/web server) decodes/normalizes the ID
    differently than the authorization layer reads it, so the two layers disagree about which object
    is being requested and the auth check validates against the wrong string.
12. Chain 2-3 of the above when no single technique works (e.g. version downgrade + trailing slash).

**GraphQL-specific lesson:** an IDOR doesn't have to start as an IDOR hunt. Testing an
"edit profile" GraphQL mutation for XSS surfaced a `userid` variable in the payload —
any authenticated edit/update mutation that carries an explicit object-id variable is
worth testing by swapping in a second test account's ID while keeping your own session
token. When triage objects "the ID isn't guessable," don't drop the finding — spend time
hunting a secondary feature (invite-by-email, add-member, sharing, search, notifications)
that discloses the target ID to an unprivileged party; that disclosure path is itself
often reportable and is frequently the missing link that converts a dismissed IDOR into
an accepted one. A low-friction "invite/add member" flow that returns or displays the
invited party's internal ID is a recurring leak point.

**Proof discipline:** the baseline-403 + variant-200 request/response pair, side by side
with every variant logged, is itself the PoC — no separate exploit script required.
