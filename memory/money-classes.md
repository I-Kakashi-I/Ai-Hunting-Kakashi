# MONEY CLASSES — bug classes that have real impact and convert to a payout

Purpose: stop hunting "valid but worthless". A finding pays only when you can state its
impact in one sentence and that sentence contains one of the seven outcomes below.
Everything else is a triager's N/A.

Governing rule: **if you cannot write `An attacker can <ACTION> <VICTIM/ASSET> and gain
<CONCRETE THING>` using only things you demonstrated in HTTP, it is not a money bug.**

---

## 1. The seven outcomes that get paid

| # | Outcome | The sentence that gets paid | Typical payout |
|---|---|---|---|
| A | **Account takeover** | "An attacker can log in as any user / persist access to their account." | $5k–45k |
| B | **Other people's sensitive data** | "An attacker can read messages/PII/documents/invoices belonging to other users." | $1k–25k |
| C | **Money movement** | "An attacker can pay less, get refunded more, double-spend, or mint balance." | $2k–15k |
| D | **Code execution** | "An attacker can run commands on the server / execute code in a privileged client." | $10k–110k |
| E | **Admin privilege** | "An attacker can perform admin-only actions as a non-admin." | $2k–25k |
| F | **Tenant escape** | "An attacker can read/modify another organisation's data in the same SaaS." | $5k–30k |
| G | **Infrastructure compromise** | "An attacker obtains cloud credentials / reaches internal services / metadata ends up attacker-controlled." | $5k–33k |

Anything that produces none of A–G is **not** in this file. It may still be a valid bug —
it is not money.

---

## 2. Tier 1 — real impact AND findable

These seven are where a solo hunter working a normal web/API program actually earns.
Ranked by (payout × hit rate ÷ effort).

### 2.1 IDOR / BOLA — outcome B, E, F
- **Impact statement**: "User A can read/modify User B's `<resource>` by changing `<id>`."
- **Proof required**: two real accounts. Request as A, change only the ID, receive B's data
  or mutate B's object, then **verify from B's session that the change happened**.
- **Pays**: $1k–20k (proven in our corpus: $15,000 Oxo report-details IDOR, $4,500
  Facebook primary-email IDOR).
- **Hit rate**: highest of any class. Every endpoint with an ID is a candidate.
- **Dupe risk**: medium on famous targets, **low on mid-size B2B SaaS**.
- **Where to look**: `/api/v1/<resource>/{id}`, export endpoints, share/collaboration links,
  invoice PDFs, attachment downloads, `user_id` in POST bodies, GraphQL `node(id:)`,
  "switch organisation" endpoints, webhook payload fetchers.

### 2.2 BFLA — broken function-level authorization — outcome E
- **Impact statement**: "A normal user can invoke the admin endpoint `POST /admin/<x>` and
  the effect is applied."
- **Proof**: call an admin-only endpoint from a normal account; show the server-side state
  change (new admin created, user banned, config changed, data exported).
- **Pays**: $2k–25k. Frequently *higher* than IDOR because the word "admin" is in the title.
- **Hit rate**: high. **Our corpus has ZERO writeups on this** — that is a blind spot, not a
  sign it doesn't exist.
- **How to find**: pull the admin SPA's JS bundle and enumerate every `/admin/*` route;
  replay each with a normal-user token. Also try `X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Prefix`, path case (`/Admin/`), trailing `/`, `//admin/`, `/admin/.`,
  and HTTP method swap (`GET` on an admin `POST` route often skips the guard).

### 2.3 Auth / ATO chain — outcome A
- **Impact statement**: "An attacker can take over any account knowing only the email."
- **Proof**: complete takeover of a *second, owned* test account from the attacker's session.
  Then state which precondition the victim must have (none > clicking a link > being logged in).
- **Pays**: $5k–45k (corpus: **$44,250 Facebook OAuth redirect**; $10,000 XXE escalated).
- **Composition** (each primitive alone is Low, the chain is the money):
  reset-token leak → reset poisoning → email change without re-auth → session not invalidated
  → OAuth `redirect_uri` laxness → account-linking CSRF → MFA-required-flag missing on one
  endpoint → login CSRF into attacker session.

### 2.4 Mass assignment — outcome E
- **Impact statement**: "An attacker sets `role=admin` / `verified=true` / `balance=99999`
  in a profile update and the server applies it."
- **Proof**: one request adds a field; response or a follow-up read shows the privileged
  value persisted and grants the privilege.
- **Pays**: $2k–15k. **Only 3 writeups in our corpus** — under-hunted.
- **How to find**: for every write endpoint, add fields the UI never sends. Read the GET
  response first and send every field back with escalated values. Nested objects too
  (`{"user":{"role":"admin"}}`).

### 2.5 Business logic / price tampering — outcome C
- **Impact statement**: "An attacker completes checkout paying $0.01 for a $500 item" or
  "an attacker refunds more than they paid".
- **Proof**: order confirmation showing the wrong total, then the fulfilled order/credit.
- **Pays**: $2k–15k. **Lowest dupe rate of any class** — nobody writes these up, so nobody
  is racing you.
- **Where**: quantity negative, price field client-trusted, coupon stacking, currency swap
  (KWD/JPY zero-decimal), gift-card partial redemption, refund-after-delivery, trial reset,
  seat-count manipulation, shipping-tier swap, discount applied before/after tax.

### 2.6 Multi-tenant isolation break — outcome F
- **Impact statement**: "An attacker in org A can read org B's `<data>` by
  `<changing org id>`."
- **Proof**: two orgs you own; A reads B's data.
- **Pays**: $5k–30k. **B2B SaaS pays more than consumer** and has fewer hunters.
- **How to find**: every request carries a tenant identifier somewhere — subdomain, path,
  header, JWT claim, body field, cookie. Change *only* that and watch for a 200 with data.

### 2.7 SSRF that returns data — outcome G
- **Impact statement**: "An attacker makes the server fetch `169.254.169.254` and receives
  IAM credentials in the response" — *not* "the server made a DNS lookup".
- **Proof**: the metadata body, or an internal service's response, echoed back. Blind DNS
  hit alone is a Low.
- **Pays**: $5k–33k (corpus: **$33,000** SSRF via image proxy; **$8,000** K8s SSRF via a
  hidden HTTP header → entire internal network).
- **Where**: URL fetchers, PDF/render/preview generators, webhook config, image import,
  RSS/feed readers, "import from URL", screenshot services, OAuth JWKS fetch, SSO metadata
  fetch.

---

## 3. Tier 2 — real impact, lower hit rate, higher ceiling

| Class | Outcome | Proof you must show | Payout |
|---|---|---|---|
| **File upload → RCE or admin-viewed stored XSS** | D / A | `whoami` output, or payload renders in the staff console | $5k–40k |
| **Path traversal → RCE chain** | D | code exec, not just `/etc/passwd` | up to **$111,750** (Meta) |
| **Deserialization / SSTI / command injection** | D | command output / arithmetic-evaluated template | $10k–110k |
| **SQLi with real extraction** | B | schema + rows from a table you shouldn't see | $2k–20k |
| **GraphQL IDOR / missing mutation authz** | B / E | object by ID from another account; admin mutation accepted | $2k–15k |
| **OAuth `redirect_uri` abuse** | A | auth code delivered to your origin → session as victim | $5k–45k |
| **Password-reset token flaws** | A | reset *another* account's password end-to-end | $3k–20k |
| **JWT forgery (alg confusion / `kid` / weak key)** | A / E | forged token accepted on a privileged endpoint | $5k–25k |
| **Blind XSS in staff/admin console** | A | OOB callback from the staff browser + screenshot of the stored payload | $5k–**250k** |
| **Race condition on money/tokens** | C | two successful withdrawals from one balance | $2k–10k |
| **SAML XSW / assertion forgery** | A / E | login as arbitrary user at the SP | $5k–30k |
| **Subdomain takeover** | A *(only when chained)* | **not** the dangling CNAME — the cookie/OAuth/email interception you gain | $200–2k alone, much more chained |

---

## 4. Chain-only — never report the primitive alone

These exist to unlock a Tier 1/2 impact. Reporting them standalone is what earns N/A.

| Primitive | Alone | Chained to |
|---|---|---|
| Open redirect | rejected | OAuth `redirect_uri` → code theft → ATO ($44k) |
| Cache poisoning | "theoretical" | unkeyed header that leaks a victim token |
| Cache deception | low | `.css` suffix caching a reset token → ATO |
| CORS misconfig | low | credentialed read of a sensitive endpoint → data theft |
| Self-XSS | **always rejected** | login CSRF / click-to-copy → real stored XSS ($62.5k) |
| Clickjacking | rejected | framed OAuth consent / MFA-disable / transfer |
| Stored XSS (consumer page) | $500–2k | same XSS in the **admin** view → $5k–250k |
| Subdomain takeover | $200–2k | cookie scope or `redirect_uri` on that host → ATO |
| Reflected XSS | $0–1k | token theft in a privileged origin, or XSS→RCE ($22.5k) |
| Info disclosure | low | leaked key → cloud takeover; leaked source → new bugs |
| Rate-limit absence | low | OTP brute → ATO; reset-token brute → ATO |
| Username enumeration | low | feeds password spray (which is usually OOS) |

---

## 5. Do not hunt for money — these never pay

| Class | Why | What it pays instead |
|---|---|---|
| Missing `X-Frame-Options` / CSP / HSTS / `X-Content-Type-Options` | best-practice noise | $0 |
| TLS/cipher/cert config | $0 | $0 |
| SPF / DMARC / DKIM missing | $0 unless delivered-to-inbox proof | $0–500 |
| Clickjacking alone | "requires user interaction" | $0 |
| Open redirect alone | "no impact" | $0 |
| CORS alone | "no sensitive data" | $0 |
| CSV / formula injection | "requires opening in Excel" | $0–500 |
| Log injection | "no impact" | $0 |
| Version / banner disclosure | informative | $0 |
| DoS | usually out of scope | $0 |
| Weak password policy | rejected | $0 |
| Username enumeration alone | low | $0–200 |
| Self-XSS | always rejected | $0 |
| Blind SSRF with no data returned | downgraded | $0–500 |
| Tabnabbing / reverse tabnabbing | informative | $0 |
| Missing rate limit on a non-auth endpoint | low | $0–200 |

**If a class appears in this table, it is chain fuel or nothing. Do not spend a report slot.**

---

## 6. The corpus evidence (21 author-stated payouts)

Every payout ≥ $10,000 in our own writeup corpus is either a **chain** or a **privileged
context**. Not one is a plain single-class bug.

| Payout | Class | What made it pay |
|---|---|---|
| $250,000 | Blind XSS | XSS executing in a **staff** browser |
| $111,750 | Path traversal | traversal **+ DLL hijack** (2 bugs) |
| $62,500 | XSS | self-XSS **+** a second trick — $0 alone |
| $44,250 | OAuth | lax `redirect_uri` **and** an open redirect |
| $40,000 | Path traversal | limited traversal **→ RCE** |
| $22,500 | XSS→RCE | XSS **in a dev workstation → code exec** |
| $20,000 | Deserialization | PHP deser **→ RCE** |
| $15,600 | Buganizer access | **internal tool** access |
| $15,000 | IDOR | other users' report details |
| $10,080 | Source disclosure | **full source dump** |
| $10,000 | XXE | "limited XXE **→ critical**" (started at $1,000) |
| $10,000 ×2 | Deserialization | Google AppSheet **→ RCE** |
| $10,000 | XSS | Yahoo Mail stored XSS |
| $8,000 | SSRF | **hidden header → K8s internal network** |
| $5,000 | Stored XSS | Google, stored in a served context |
| $4,500 | IDOR | primary email address of any user |
| $2,000 | Cache deception | cracked SameSite first |
| $1,500 | XSS | advanced multi-vector |

Honest caveat: this is **survivorship-biased** — people write up the big ones. The realistic
median for a *valid* report on HackerOne is closer to $500–1,500. These figures are the
ceiling you are aiming at, not the average you should budget on.

---

## 7. The 90-minute money sweep (order of operations on any target)

Do this in order. Stop and report as soon as one lands.

1. **`[0–15m]` Enumerate the ID surface.** Log in with two accounts. Crawl every
   authenticated page, capture every request with a numeric/UUID/slug identifier, every
   body field that looks like an owner, every `org`/`tenant`/`account` parameter.
   → *IDOR/BOLA + tenant escape.*
2. **`[15–30m]` Replay everything with account B's identifiers.** One variable at a time.
   Confirm the server-side effect from B's own session.
3. **`[30–45m]` Admin route sweep.** Pull the admin bundle from JS, replay `/admin/*` routes
   and every privileged mutation with a normal token. Try the bypass ladder.
   → *BFLA, often the biggest single payout on the target.*
4. **`[45–60m]` Write-endpoint field injection.** For every PUT/PATCH/POST, resend with
   added `role`/`verified`/`balance`/`org_id`/`is_admin`/`plan`/`credits`.
   → *Mass assignment + privilege escalation.*
5. **`[60–75m]` URL-fetching features.** Every "import from URL", webhook, avatar, PDF,
   screenshot, preview. Point at your OOB, then at metadata.
   → *SSRF with data return.*
6. **`[75–90m]` Money math.** Cart, coupon, quantity, currency, refund, seats, trial.
   Negative numbers, zero-decimal currencies, stacking, races.
   → *Business logic — the least-contested category.*

If all six come back clean, the target is either hardened or the surface is thin: pivot,
don't grind. No Tier-1 hit in 90 minutes is a signal, not a failure.

---

## 8. How this is wired into the pipeline

`runtime/idea_rules.json → money_class_boosts` applies a payout multiplier inside
`idea_matrix.compute_score()`, so the generated backlog is ordered by money, not by
severity alone:

- **×1.7** — api-bola, export-idor, share-authz, graphql-idor, api-mass-assignment,
  price-tamper, coupon-race, graphql-fintech, idempotency, oauth-redirect,
  oauth-open-redirect, oauth-token-table-confusion, reset-poisoning
- **×1.5** — admin-auth-bypass, session-fixation, saml-xsw, saml-audience, auth-reset,
  webhook/pdf/render/preview-ssrf, upload-path-traversal, lfi-ladder,
  upload-bypass-ladder, download-traversal
- **×1.35** — mxss, cspt, sanitize-reparse, dangling-markup, dom-clobbering, postmessage,
  reflection-xss, web-cache-poison, cache-deception, smuggling, cswsh, email-confirm-race,
  invite-brute, graphql-batching, api-auth-gap, api-versioning, spec-hidden-endpoints,
  llm-idor
- **×0.75** — cors-audit, auth-enumeration, password-policy, csp-form-action-gap, xs-leak

The demoted list is deliberately short and evidence-based: those five are the classes our
own FP lessons show triage rejects as standalone. Everything in §5 that is not a huntable
idea class simply never generates an idea.
