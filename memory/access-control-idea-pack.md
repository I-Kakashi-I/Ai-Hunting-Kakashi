# ACCESS-CONTROL IDEA PACK — IDOR / BOLA / BFLA / mass assignment / tenant escape

Source seed: 39 Medium access-control writeups (browser-searched 2026-11-25, ≥2023, in
`writeups/raw/medium-search-ac/`) + 8 verified Medium tag feeds + `hunt-idor`, `hunt-access-control`,
`hunt-api-misconfig`, `hunt-graphql`, `memory/targets/{idor,api-authorization,mass-assignment,
multi-tenant-isolation,403-bypass,admin-panel-exposure,shadow-api}.md`.

**Why this pack exists:** OWASP A01 is the #1 web risk and the highest-payout class we can actually
find. Our corpus ratio was lopsided — IDOR 42 writeups, mass assignment 3, **BFLA 0**, multi-tenant
0. That is not evidence the bugs are rare; it is evidence we had no playbook. This is the playbook.

**Money framing:** access control gives outcome **B** (other people's data), **E** (admin privilege),
and **F** (tenant escape) — three of the seven paid outcomes. It does *not* need RCE skill, exotic
tooling, or a WAF bypass. It needs two accounts and discipline.

---

## Class 1 — IDOR / BOLA (object-level authorization)

The server accepts an object identifier and returns/modifies the object without checking that the
caller owns it.

### 1.1 Where identifiers hide (all 12 carriers — test every one)

| # | Carrier | Example |
|---|---|---|
| 1 | Path segment | `GET /api/v1/invoices/1042` |
| 2 | Query param | `GET /api/export?report_id=1042` |
| 3 | JSON body field | `{"user_id": 1042}` on a POST/PATCH |
| 4 | Nested body | `{"order":{"customer":{"id":1042}}}` |
| 5 | Header | `X-User-Id`, `X-Account-Id`, `X-Org-Id` |
| 6 | Cookie | `user_id=1042`, `org=1042` |
| 7 | JWT claim | `sub`, `uid`, `org_id`, `tenant` inside the token |
| 8 | GraphQL argument | `node(id: "VXNlcjoxMDQy")`, `user(id: 1042)` |
| 9 | Multipart field | same as body but on a file upload |
| 10 | Filename | `/files/1042_contract.pdf`, `/avatars/1042.png` |
| 11 | Referer / Origin | some apps derive the object from the referer path |
| 12 | Route path suffix | `/api/users/me/../1042` (see CSPT §3 in client-side pack) |

### 1.2 The three-request method (do this on every object endpoint)

```
R1  GET /api/v1/<resource>/<MY_ID>      as account A   -> 200, my object
R2  GET /api/v1/<resource>/<VICTIM_ID>  as account A   -> ??? 
R3  GET /api/v1/<resource>/<MY_ID>      as account B   -> 200, proves the ID space is shared
```
- R2 returns the victim's object → **IDOR confirmed** (outcome B).
- R2 returns 200 but with *my* object → server ignores the ID; try it on a write endpoint.
- R2 returns 403 → the object-level check exists here; try a sub-resource, an export, a bulk
  endpoint, or a different HTTP method on the same route.
- R2 returns 404 → the object exists but is hidden from me; try the victim ID on
  `PATCH`/`DELETE` (some apps check read but not write).

### 1.3 Twelve IDOR patterns that pay

1. **Sequential integer** — classic; still everywhere on older APIs.
2. **UUID but leaked** — UUIDs appear in emails, shared links, exports, JS state, and other users'
   public profiles. A UUID is not an authorization control.
3. **Base64 of an integer** — decode, increment, re-encode (`eyJpZCI6MTA0Mn0=`).
4. **Hash of an integer** — short numeric hash (e.g. `1042` → `d41d8`); often enumerable offline.
5. **Composite key with a mutable half** — `/org/8/user/9`: keep `9`, change `8`.
6. **Slug vs ID mismatch** — `/post/my-post` resolves by slug; `/api/post/1042` resolves by ID and
   skips the visibility check.
7. **GraphQL global ID** — base64 `Type:ID`; decode, change the ID, re-encode. Nodes often lack
   per-object authz even when the REST route has it.
8. **Bulk / batch endpoint** — `GET /api/items?ids=1,2,3,1042` returns all, and authz is applied to
   *none* or only to the first.
9. **Export / report job** — `POST /api/export {"filter":{"user_id":1042}}` — authz applied to the
   dashboard, not the export worker.
10. **Attachment / download token** — `/download?token=<victim token>`; tokens often predictable or
    not bound to the session.
11. **Second-order IDOR** — create object X referencing victim's resource; the *worker* that
    processes it never checks ownership (email job, PDF render, webhook delivery).
12. **IDOR via "me" fallback** — `PATCH /api/users/me {"id":1042}` — the route says `me` but the body
    ID wins.

### 1.4 Blind IDOR

No data returned? Still a finding if you can observe a side effect:
- Adding the victim to *your* list (the victim appears in your share list).
- A counter incrementing on the victim's side.
- An email/notification arriving at a mailbox you control (set the victim's email field where you can).
- A timestamp changing (`updated_at` moves after your request).

### 1.5 Proof discipline (what makes triage accept it)

- Two real accounts, both yours. Named `a@…` and `b@…` in the report.
- Show **R2 returns B's data** and **B can see the object in their own UI** — this proves the data is
  genuinely B's rather than public.
- For writes: show B's session observing the change (reload B, see the new value).
- Use a canary: set a unique string from A's request, grep B's response for it.

---

## Class 2 — BFLA (function-level authorization) — **our largest blind spot**

BOLA = "I can touch *your object*". BFLA = "I can call *your function*". A normal user invoking an
admin-only endpoint.

### 2.1 Route discovery (find the admin surface before you test it)

1. **Pull the admin SPA bundle.** Admins often load a *different* JS bundle (`admin.js`,
   `console.js`, chunks with `admin`/`manage`/`internal` in the name). Grep it for `/api/` paths.
   Every route in that bundle is a BFLA candidate — the UI hides it, the server may not.
2. **Swagger / OpenAPI.** `/swagger.json`, `/openapi.json`, `/v2/api-docs`, `/api-docs`,
   `/swagger/v1/swagger.json`. Grep for `"security": []` and admin-tagged paths.
3. **`OPTIONS` on known routes** — the `Allow` header often reveals `DELETE`/`PUT` methods the UI
   never uses.
4. **Sitemap / robots / `/.well-known/`** — internal paths leak here routinely.
5. **Wayback / urlscan** for `/admin`, `/internal`, `/manage`, `/ops`, `/backoffice`.
6. **Error messages** — a 403 usually names the required role. That tells you what to escalate to.
7. **Version comparison** — `v1` has the admin route, `v2` hides it; the *servers* of both are live.

### 2.2 The BFLA bypass ladder (change one variable at a time)

| # | Technique | Example |
|---|---|---|
| 1 | **Just call it** | `POST /api/admin/users/1042/ban` with a normal token |
| 2 | **Method swap** | guard on `POST`, not on `GET`/`PUT`/`DELETE`/`PATCH`/`HEAD` |
| 3 | **Method override** | `X-HTTP-Method-Override: DELETE`, `_method=DELETE`, `?method=DELETE` |
| 4 | **Path case** | `/API/Admin/Users`, `/api/ADMIN/users` |
| 5 | **Trailing slash** | `/api/admin/users/` |
| 6 | **Double slash** | `//api/admin/users`, `/api//admin/users` |
| 7 | **Dot segment** | `/api/admin/./users`, `/api/public/../admin/users` |
| 8 | **Encoded slash** | `/api%2fadmin%2fusers`, `/api/admin%2Fusers` |
| 9 | **Semicolon / matrix** | `/api/admin;x=1/users`, `/api/users/;/admin` |
| 10 | **`X-Original-URL`** | `X-Original-URL: /api/admin/users` (front-end rewrites, back-end honors) |
| 11 | **`X-Rewrite-URL`** | same family |
| 12 | **`X-Forwarded-Prefix`** | `X-Forwarded-Prefix: /admin` |
| 13 | **Role header injection** | `X-User-Role: admin`, `X-Role: admin`, `X-Admin: true`, `X-Is-Admin: 1` |
| 14 | **Version downgrade** | `/api/v2/admin/x` 403 but `/api/v1/admin/x` 200 |
| 15 | **Alternate host** | `admin.target.com` vs `api.target.com` vs `internal.target.com` |
| 16 | **Content-Type swap** | guard applied only to `application/json`; try `text/plain`, `multipart`, form |
| 17 | **Query vs body** | guard reads the body; send the privileged field as a query param |
| 18 | **GraphQL equivalent** | REST admin route guarded, but the same mutation is exposed in GraphQL |

### 2.3 Verification (the part that makes it a P1 instead of an N1)

A 200 is not a finding — prove the **effect**:
- `POST /api/admin/users/1042/ban` → then log in as 1042 and observe the ban screen.
- `POST /api/admin/export` → the exported file contains other users' data.
- `PUT /api/admin/settings` → the setting visibly changed in the admin UI (screenshot as *bonus*,
  the API response is the evidence).
- `POST /api/admin/users` with `role=admin` → log in as the created user and reach admin.

If the endpoint returns 200 but you cannot show an effect, it is a **lead**, not a finding.

### 2.4 FP traps
- A 200 with an empty body / generic error is not success. Diff against the baseline.
- `/admin` UI routes returning the SPA shell (HTML 200) are not BFLA — the API call behind it is.
- Role-checked on *read* but not *write* is still BFLA — but prove the write landed.
- An endpoint that returns only your own data despite an admin path is not BFLA.

---

## Class 3 — Mass assignment / auto-binding

The framework binds every JSON field in the request to the model. Send fields the UI never sends.

### 3.1 The method that actually works

1. **`GET` your own profile/account object** and read *every* field the server returns. That is your
   attack dictionary — the server told you the field names.
2. `PATCH`/`PUT` the same object, echoing every field back, with escalated values on the
   privilege-bearing ones.
3. Also try fields that are *not* in the response but are conventional (see wordlist).
4. Verify with a fresh `GET` **and** a privileged action (can you now reach `/admin`?).
5. If `PATCH` filters fields, try `PUT` (full replace often binds more), and try a **nested** object
   (`{"user":{"role":"admin"}}`) — filters frequently only guard the top level.

### 3.2 Field wordlist

```
role, roles, role_id, roleId, user_role, type, user_type, account_type, kind
is_admin, isAdmin, admin, is_superuser, superuser, is_staff, staff, is_owner, owner
is_verified, verified, email_verified, emailVerified, is_active, active, enabled, disabled
status, state, approved, approval_status, is_approved, moderation_status
plan, plan_id, planId, tier, subscription, subscription_plan, is_premium, premium
credits, balance, wallet, points, coins, tokens, quota, limit, max_users, seats
org_id, orgId, organization_id, tenant, tenant_id, company_id, workspace_id, team_id
account_id, accountId, owner_id, ownerId, created_by, user_id, userId
permissions, scopes, groups, entitlements, features, feature_flags, flags, flags.admin
trusted, internal, is_internal, is_partner, partner, beta_access, early_access
price, amount, total, discount, discount_percent, unit_price, currency
```

### 3.3 Framework-specific quirks

| Stack | Where it breaks |
|---|---|
| **Rails** | `permit!`, or `params.permit(:a, :b)` then `Model.new(params)` — and the 2026 `each_key` bypass |
| **Laravel** | `$request->all()` into `fill()`; `$guarded = []` instead of `$fillable` |
| **Django** | `ModelForm(fields='__all__')`, DRF `fields = '__all__'`, `serializers` without `read_only` |
| **Spring** | `@ModelAttribute` on a `User`, Jackson `@JsonAnySetter`, no `@JsonIgnoreProperties` |
| **Node/Express** | `Object.assign(user, req.body)`, `_.merge`, `new User(req.body)`, Mongoose `strict:false` |
| **PHP plain** | `foreach ($_POST as $k=>$v) $user->$k = $v;` |
| **.NET** | `[Bind]` without `Include`, `UpdateModel`, `TryUpdateModel` |
| **Go** | `json.Unmarshal` into the model struct directly, no DTO |

### 3.4 FP traps
- Setting a field that persists but grants **nothing** (e.g. `nickname`) is not mass assignment
  with impact. The field must change authorization, identity, or money.
- Make sure you did not add the field via an *admin* token.
- If the escalation only changes *your own* role in the UI but the API still denies admin actions,
  it is a lead.

---

## Class 4 — Multi-tenant escape

Same bug as IDOR but crossing an organisation boundary — the highest-paying variant on B2B SaaS.

### 4.1 Tenant carriers (change exactly one)

| Carrier | Example | Test |
|---|---|---|
| Subdomain | `acme.app.com` | `evil.app.com` with acme's cookie/JWT |
| Path | `/org/acme/invoices` | `/org/evil/invoices` |
| Header | `X-Org-Id: 12` | `X-Org-Id: 13` |
| JWT claim | `{"org":12}` | re-sign with `org:13` (needs weak secret — use the JWT ladder) |
| Body | `{"org_id":12}` | `{"org_id":13}` |
| Query | `?org=12` | `?org=13` |
| Cookie | `current_org=12` | `current_org=13` |
| **Host header** | `Host: acme.app.com` | `Host: evil.app.com` — several SaaS resolve the tenant from `Host` |

### 4.2 Where tenant bugs concentrate

1. **Org switcher** — the endpoint that "switches context" usually takes an org ID and issues a new
   scoped token; it frequently does not check membership of the target org.
2. **Invites** — `POST /org/{id}/invite` inserting a user into *another* org, or inviting yourself
   into a victim org by guessing the invite token/slug.
3. **Exports & reports** — the export worker takes `org_id` from the body, not the session.
4. **Webhooks** — webhook config is per-org; reading/writing another org's webhook URL gets you their
   event stream (this is the $850 published pattern: a *viewer* role reading automations + webhook data).
5. **Audit log** — often the least-guarded read endpoint, and it contains everything.
6. **Billing / invoices** — PDF invoices are per-org and frequently served by a bare ID.
7. **SSO / SCIM config** — cross-org SSO config read → IdP secrets.
8. **Host-header tenancy** — if the app resolves the tenant from `Host`, try
   `Host: victim.app.com` on your own session (see §4.1 last row).

### 4.3 Proof
Two organisations you own, A and B. From A's membership, read B's data. Then show B's own UI showing
the same object exists in B — this rules out "public data".

### 4.4 FP traps
- Public/shared resources (templates, public docs, marketplace listings) are not tenant escapes.
- A 200 on a tenant-scoped path that returns an *empty* list may just be a scoped query with no data.
- Cross-tenant read of *your own* data reflected back is not a finding.

---

## Class 5 — Privilege escalation (vertical, inside one tenant)

| Vector | Test |
|---|---|
| Boolean cookie flip | cookie `is_admin=false` → `true` (published pattern: flipping one cookie walked into the admin panel) |
| Role field in profile | see §3.2 |
| Role in JWT | edit the claim; if the signature is not verified → forged admin |
| GraphQL mutation | `updateUser(role:"ADMIN")` |
| Plan upgrade | `changePlan(plan:"enterprise")` without payment |
| Feature flag | `{"features":{"admin_console":true}}` |
| Team-role escalation | team member changes their own role to owner |
| Invite-as-admin | create an invite with `role=admin` and accept it |

Proof: reach an admin-only page or perform an admin-only action after the escalation.

---

## Class 6 — GraphQL access control

1. **Introspection** → enumerate every `Mutation`. Mutations are where authz is most often missing.
2. **Global ID decoding** — `node(id:)` takes base64 `Type:ID`. Decode, swap the ID, re-encode.
   `node()` frequently bypasses the per-type resolver's authz.
3. **Alias batching** — send 100 aliased queries in one request; if authz is per-request rather than
   per-field, some succeed.
4. **Field-level authz** — a type is guarded for `email` but not for `phone`/`address`/`ssn`.
   Request every field of a type you can reach.
5. **Mutation without authz** — `deleteUser`, `updateOrg`, `addMember`, `setRole` reachable as a
   normal user.
6. **Query-cost/authz bypass by nesting** — deep nesting sometimes skips the guard applied at depth 1.
7. **Subscription authz** — subscribe to another user's/tenant's channel.

FP trap: introspection enabled alone is Informational. Introspection → a mutation that changes
state as a normal user is the money.

---

## Class 7 — API-specific structures that hide access-control bugs

| Structure | Why it hides bugs | Test |
|---|---|---|
| **Versioned APIs** | `v1` still live, older authz | call the same operation on every version |
| **Shadow / zombie endpoints** | undocumented, unguarded | Wayback + JS bundle + swagger diff |
| **Bulk / batch endpoints** | authz applied to the batch, not the items | include one foreign item |
| **Export / async jobs** | worker has no session, takes IDs from the job payload | put a foreign ID in the filter |
| **Webhook delivery** | fetches a URL you control; also *leaks* other orgs' events | read the webhook config of another org |
| **Internal API on the same host** | `/internal/*`, `/private/*`, `/ops/*` | direct call |
| **Mobile / legacy endpoints** | built before the authz middleware existed | extract from the APK, call it |
| **`me`-style routes with an ID body** | route name says me, body wins | see §1.3 pattern 12 |

---

## CHAINS (access control → money)

| Chain | Severity |
|---|---|
| IDOR on profile → victim email → password reset takeover | Critical (A + B) |
| Mass assignment `role=admin` → admin export of all users | Critical (E → B) |
| BFLA on invite endpoint → invite yourself as owner of a victim org | Critical (F + E) |
| Tenant escape on webhook config → read all victim org events | High–Critical (F) |
| BOLA on invoice PDF → mass PII download via enumeration | Critical (B, mass) |
| IDOR on `reset_token` field → ATO without email access | Critical (A) |
| BFLA on `PATCH /admin/users/{id}` → change victim's email → reset → ATO | Critical (E → A) |
| GraphQL `node()` IDOR → enumerate 100k users (published: HackerRank) | High (B, mass) |
| Privilege escalation via cookie flip → admin panel → data export | Critical (E) |
| Tenant escape + export job → cross-tenant bulk data | Critical (F, mass) |

---

## Resource map

| Class | Session skill | Memory note | skills2 | Bank |
|---|---|---|---|---|
| IDOR / BOLA | `hunt-idor`, `idor-access-control` | `memory/targets/idor.md` | `skills2/idor*` | hunting-ideas IDOR |
| BFLA | `hunt-access-control` | `memory/targets/api-authorization.md` | `skills2/*access-control*` | — |
| Mass assignment | `hunt-api-misconfig` | `memory/targets/mass-assignment.md` | `skills2/mass*` | — |
| Tenant escape | `hunt-idor` | `memory/targets/multi-tenant-isolation.md` | `skills2/*tenant*` | — |
| 403 / admin bypass | `hunt-access-control` | `memory/targets/403-bypass.md`, `admin-panel-exposure.md` | `skills2/*403*` | — |
| GraphQL authz | `hunt-graphql` | `memory/targets/graphql.md` | `skills2/graphql*` | hunting-ideas GraphQL |
| Shadow API | `hunt-shadow-api` | `memory/targets/shadow-api.md` | `skills2/*shadow*` | — |
| Money framing | — | `memory/money-classes.md` | — | — |

---

## FP traps (access control global)

1. **Public data.** Before reporting "I can read X", confirm X is not already public. Load the object
   in a logged-out browser. This single check kills most false IDORs.
2. **Your own data via a different path.** A 200 that returns *your* object is not IDOR.
3. **Empty 200.** `{"data":[]}` is not access — it is a correctly scoped empty query.
4. **403 vs 404.** A 404 can mean "exists but hidden" — do not report the 404, probe further.
5. **Admin UI reachable but API denies.** Rendering the SPA shell is not privilege escalation.
6. **Field persists but grants nothing.** Mass assignment needs an authorization/identity/money change.
7. **Self-escalation only in local state.** If the server re-checks on the next request, it is a lead.
8. **Rate-limited enumeration presented as mass IDOR.** Prove ≥2 distinct foreign objects, ideally 3,
   then state that the pattern is enumerable.
9. **A "shared" resource.** Team-shared docs, public templates, marketplace items are supposed to be
   cross-visible.
10. **Duplicate risk is highest here.** Check `memory/ALREADY_REPORTED.md` and `dupe_precheck.py`
    before writing: IDOR on famous targets is the most-duplicated class in bug bounty. Mid-size B2B
    SaaS is where the uncontested volume is.

---

## The 60-minute access-control sweep (run this on every target, in order)

```
[0-10]  Log in with A and B. Crawl every authenticated page with both.
        Record: every endpoint, every ID-shaped value, every body field that looks like an owner,
        every org/tenant header or param.

[10-20] Replay A's requests as B and B's as A. One variable at a time.
        Confirm foreign data + confirm the object exists in the owner's own UI.

[20-30] Pull the admin bundle + swagger. List every /admin, /internal, /ops route.
        Replay each with a normal token. Then run the 18-step BFLA ladder.

[30-40] For every write endpoint: GET the object, then PATCH with all fields + the §3.2 wordlist.
        Check role/plan/verified/org_id/balance.

[40-50] For every tenant carrier (§4.1): change only that value, look for foreign data.
        Try Host-header tenancy.

[50-60] GraphQL: introspect, decode a global ID, swap it, and hit one admin mutation.

Stop and report the moment one lands. Then verify from the victim's own session before writing.
```
