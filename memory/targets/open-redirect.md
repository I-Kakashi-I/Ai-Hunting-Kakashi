# Open Redirect — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-open-redirect.md for the full playbook.

## Entry points to check
- [ ] `?redirect=`, `?next=`, `?return_url=`, `?continue=`, `?dest=` and similar post-login/logout
      redirect params
- [ ] OAuth/SSO `redirect_uri` / `post_logout_redirect_uri` parameters
- [ ] Email link-tracking/click-through redirectors
- [ ] Meta-refresh or JS-based (`window.location`) client-side redirects driven by a URL param

## Quick tests
- [ ] Absolute URL to an external domain (`https://attacker.test`)
- [ ] Protocol-relative URL (`//attacker.test`)
- [ ] Backslash variants (`/\attacker.test`, `https:/\attacker.test`) — browsers often normalize
      these to protocol-relative
- [ ] Whitelisted-domain-prefix bypass (`https://target.com.attacker.test`,
      `https://attacker.test/target.com`, `https://target.com@attacker.test`)
- [ ] Double-encoding and null-byte tricks on the redirect parameter

## Red flags that mean "stop and go deep"
- [ ] Any variant above results in a 3xx `Location:` header to an attacker-controlled host
- [ ] The redirect is reachable BEFORE auth completes and flows into an OAuth `redirect_uri` —
      chain toward token theft (see hunt-oauth / hunt-ato)

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Redirect parameter is validated against an allowlist that correctly rejects every bypass
  attempt tried — confirm by testing ALL the variants above, not just the plain absolute-URL case
- "Redirect" that's actually just reflected into a `<a href>` on an intermediate confirmation page
  (user must click) with no auto-follow — still worth noting but lower severity than auto-redirect

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: skills2/hunt-open-redirect (28 disclosed H1 reports) + writeups/index.md matches.

### Checklist additions
1. Discover candidates systematically, not just the obvious `?redirect=`: `?next=`, `?url=`,
   `?return=`/`?returnTo=`, `?continue=`, `?dest=`/`?destination=`, `?go=`, `?forward=`,
   `?location=`, `?target=`, `?redir=`, `?redirect_uri=`, `?callback=`, `?checkout_url=`,
   `?success_url=`, `?cancel_url=`; and the route shapes `/logout?returnTo=`, `/login?next=`,
   `/sso?callback=`.
2. Bypass ladder to exhaust before calling a redirect allowlist "secure": absolute URL
   (`https://evil.com`), protocol-relative (`//evil.com`), backslash (`/\evil.com`,
   `https:/\evil.com`), at-sign confusion (`https://target.com@evil.com`), double-slash with
   traversal (`//evil.com/%2F..`), URL-encoding (`%2Fevil.com`), null byte
   (`evil.com%00target.com`), whitespace (`evil.com%09`/`%20`), `javascript:`/`data:` URI sinks,
   subdomain-prefix trick (`https://target.com.evil.com`), fragment trick
   (`https://evil.com#.target.com`).
3. DOM-based open redirect: server-side `Location:` grepping misses JS-only redirects. Grep JS
   bundles for `location *=|location\.(href|assign|replace)\(|window\.open\(` combined with
   `location.hash`/`location.search`/`URLSearchParams`/`document.referrer` as the source — confirm
   in an actual browser, curl can't execute JS.
4. OAuth chain test (the highest-value escalation): check whether `redirect_uri` on the
   `/oauth/authorize` endpoint accepts an in-scope path that is itself an open redirect —
   `redirect_uri=https://target.com/redirect?url=https://evil.com` — auth-code theft → ATO.
5. Server-side redirect → SSRF escalation: if the backend itself fetches/follows the redirect
   target (not just a client 3xx), probe `169.254.169.254` cloud metadata through the redirect
   chain.
6. Logout-redirect → session fixation: force a victim to a login endpoint with a pre-set/known
   session id via the redirect parameter.

### FP traps
- Allowlist correctly rejects the plain absolute-URL case but was never tested against the
  backslash/at-sign/fragment/encoding variants above — don't downgrade until all are tried.
- A 3xx to an external host behind a confirmation/interstitial page the user must click is real
  but lower severity than silent auto-follow — note the distinction, don't inflate severity.

### Related writeups (from writeups/index.md — read before reporting on this class)
- `authentication-bypass-oauth-authentication-bypass-on-airbnb-acquistion-using-wie...` — OAuth
  auth bypass chained through a 1-character open redirect on an acquired Airbnb property;
  textbook open-redirect→OAuth-token-theft chain.
- `server-side-request-forgery-ssrf-airbnb-chaining-third-party-open-redirect-into...` — Airbnb:
  third-party (LivePerson chat) open redirect chained into SSRF.
- `server-side-request-forgery-ssrf-ssrf-by-using-third-party-open-redirect` — generic
  third-party-redirect → SSRF pattern; check any third-party widget/integration's own redirect
  params as an SSRF pivot even when the primary target's own redirect params are clean.
- `cross-site-scripting-xss-reflective-xss-and-open-redirect-on-indeed.com-subdomai...` — reflected
  XSS co-located with an open redirect on the same parameter; always test a redirect param for
  XSS too (unsanitized echo into `<meta refresh>`/JS sink), not just 3xx.
- `miscellaneous-it-turns-out-every-site-uses-jquery-mobile-with-open-redirect-is-v...` —
  widely-deployed jQuery Mobile component shipped a redirect param that is itself XSS-vulnerable;
  when a shared third-party JS library is in play, check its own known CVEs/advisories, not just
  the first-party code.

### Sources
- skills2/hunt-open-redirect/SKILL.md

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: GitHub Gist "You do not need to run 80 reconnaissance tools to get access
> to user accounts" (clean fetch via raw gist).

- **An open redirect is not low-severity noise by default — pair it with client-side JS
  that attaches credentials to dynamically-built request URLs.** Check what headers the
  app's own JavaScript attaches (CSRF token, `Authorization: Bearer <JWT>`) to requests
  whose path is built from user-controlled input; if that path can be made to resolve
  onto a known open-redirect endpoint, the browser follows the redirect cross-origin
  carrying the credential with it.
- **Hunt path-traversal + URL-encoding combos specifically to collapse a client-built
  request path onto a different, already-known-vulnerable endpoint.** `../`, `%2f`,
  `%3f`, `%26` (decoded `&`, used here to truncate/neutralize a trailing path segment
  that would otherwise break the query string) are the toolkit — expect to iterate
  encoding variants until the collapse lines up exactly, not a first-try payload.
- **A redirect endpoint gated behind a pre-registration step is not "not directly
  exploitable."** If a separate endpoint lets you register an arbitrary destination URL
  and returns a reference/token, and a later redirect endpoint accepts that
  reference/token, chain the two: register your own server as the destination, then
  reuse the returned reference to turn any later hit on the redirect endpoint into a
  hijack.
- **Build a minimal credential-catching receiver with permissive CORS and watch the
  browser console while testing** — CORS failures on your *own* receiver are a common
  false-blocker during PoC-building, not evidence the target is safe.
- **Escalate a raw header/token capture into concrete victim-facing impact** — replay
  the captured credential against other APIs that accept it and demonstrate a real
  action (profile change, email sent to the victim) rather than stopping at "I captured
  a token."
