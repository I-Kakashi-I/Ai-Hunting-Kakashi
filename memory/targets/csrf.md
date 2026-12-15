# CSRF — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-csrf.md for the full playbook.

## Entry points to check
- [ ] Every state-changing POST/PUT/DELETE: email change, password change, account-link/unlink
- [ ] GraphQL mutations reachable via GET or with no CSRF-token check
- [ ] WebSocket handshake (cross-site WebSocket hijacking) on any real-time feature
- [ ] JSON endpoints that also accept `text/plain` or `multipart/form-data` (simple-request bypass)
- [ ] OAuth `state` parameter presence/validation on account-linking flows

## Quick tests
- [ ] Strip the CSRF token entirely and resubmit — confirm server actually rejects it
- [ ] Reuse a token from a DIFFERENT session/user — confirm it's bound per-session, not global
- [ ] Omit the `Origin`/`Referer` header entirely, then send a mismatched one
- [ ] Test `SameSite` cookie behavior with a real cross-site auto-submitting form (not just header
      inspection — prove it in a browser)
- [ ] Try changing `Content-Type` to `text/plain` on a JSON endpoint to dodge preflight

## Red flags that mean "stop and go deep"
- [ ] Any state-changing endpoint that works identically with the CSRF token removed
- [ ] `SameSite=None` or missing `SameSite` on a session cookie for a sensitive action
- [ ] CSRF token that validates against ANY valid token, not the current session's specific one

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Missing CSRF token on an endpoint that's already unreachable without a bearer token the browser
  never attaches automatically (no real cross-site exploitation path exists)
- `SameSite=Lax` correctly blocking the cross-site POST in practice despite looking "weak" on paper

## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/csrf.md: (1) CSP frame-ancestors / XFO reflected from request param (origin=, host=, redirect=) — inject %0d, %0a, %00 before the host to collapse the policy; (2) AJAX/path proxy endpoints (`?__a=1`, `?path=`, `?include=`) that mirror protected UI rarely inherit the parent's XFO — enumerate every AJAX variant and re-test independently; (3) iframe sandbox breaks JS-only framebusters (`top!=self`); (4) unguessable-ID pages are framable if the entry URL auto-redirects logged-in users to their secret ID; (5) framebuster via `html{display:none}` in CSS is defeated by blocking that CSS file; (6) chain checklist: ANY framable AJAX JSON response with sensitive data -> drag-drop-copy clickjacking to steal content; (7) OAuth device/SSO flows without `state` on user_code binding = CSRF-to-ATO; (8) GraphQL endpoints must be tested with mutation-via-GET even if docs say POST-only; (9) Login-CSRF primitive (force victim into attacker's account) deserves a separate state-machine lane — it unlocks follow-on data leaks (OAuth linkage, payment rail); (10) FP watch: SameSite=Lax blocks top-level GET-triggered state-changes in Chrome/Edge but NOT Safari — always browser-test; a blocked XHR in Chrome may still succeed as `<form target=iframe>` write.

## Checklist additions from writeups corpus -- 2026-11-05

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/csrf.md: (1) CSP frame-ancestors / XFO reflected from request param (origin=, host=, redirect=) — inject %0d, %0a, %00 before the host to collapse the policy; (2) AJAX/path proxy endpoints (`?__a=1`, `?path=`, `?include=`) that mirror protected UI rarely inherit the parent's XFO — enumerate every AJAX variant and re-test independently; (3) iframe sandbox breaks JS-only framebusters (`top!=self`); (4) unguessable-ID pages are framable if the entry URL auto-redirects logged-in users to their secret ID; (5) framebuster via `html{display:none}` in CSS is defeated by blocking that CSS file; (6) chain checklist: ANY framable AJAX JSON response with sensitive data -> drag-drop-copy clickjacking to steal content; (7) OAuth device/SSO flows without `state` on user_code binding = CSRF-to-ATO; (8) GraphQL endpoints must be tested with mutation-via-GET even if docs say POST-only; (9) Login-CSRF primitive (force victim into attacker's account) deserves a separate state-machine lane — it unlocks follow-on data leaks (OAuth linkage, payment rail); (10) FP watch: SameSite=Lax blocks top-level GET-triggered state-changes in Chrome/Edge but NOT Safari — always browser-test; a blocked XHR in Chrome may still succeed as `<form target=iframe>` write.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- devanshbatham-awesome-bugbounty-writeups

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham-awesome-bugbounty-writeups)

Add to memory/targets/csrf.md: (1) CSP frame-ancestors / XFO reflected from request param (origin=, host=, redirect=) — inject %0d, %0a, %00 before the host to collapse the policy; (2) AJAX/path proxy endpoints (`?__a=1`, `?path=`, `?include=`) that mirror protected UI rarely inherit the parent's XFO — enumerate every AJAX variant and re-test independently; (3) iframe sandbox breaks JS-only framebusters (`top!=self`); (4) unguessable-ID pages are framable if the entry URL auto-redirects logged-in users to their secret ID; (5) framebuster via `html{display:none}` in CSS is defeated by blocking that CSS file; (6) chain checklist: ANY framable AJAX JSON response with sensitive data -> drag-drop-copy clickjacking to steal content; (7) OAuth device/SSO flows without `state` on user_code binding = CSRF-to-ATO; (8) GraphQL endpoints must be tested with mutation-via-GET even if docs say POST-only; (9) Login-CSRF primitive (force victim into attacker's account) deserves a separate state-machine lane — it unlocks follow-on data leaks (OAuth linkage, payment rail); (10) FP watch: SameSite=Lax blocks top-level GET-triggered state-changes in Chrome/Edge but NOT Safari — always browser-test; a blocked XHR in Chrome may still succeed as `<form target=iframe>` write.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- ngalongc-bug-bounty-reference

> Distilled from writeups corpus -- 2026-11-05 (source: ngalongc-bug-bounty-reference)

Add to memory/targets/csrf.md: (1) Pre-auth token reuse — a valid Auth/CSRF value returned to a logged-out user that works for logged-in POSTs is a universal token; probe every public form for the authenticated-flow's token param; (2) Hot-seat proxy-pool pattern — AJAX proxies that cache the last authenticated request's upstream credentials leak OTHER tenants when the session is stripped; (3) GET-via-<img> SSO-link / account-link CSRF is a zero-click primitive, treat every /sso, /link, /connect route with a signed GET URL as suspect; (4) 'Username must match current user' fixes are bypassable with a login-CSRF primitive — always prepend one before dismissing the chain; (5) Native desktop/mobile clients expose first-party GraphQL fields (viewer.linked_accounts_info.*.access_token) not reachable from the web OAuth consumer — unpack app.asar/APK after any account-link CSRF; (6) /set-<x> vs /change-<x> endpoints: the /set-* sibling is often password-free and reusable to overwrite; test both; (7) CSRF tokens with recognizable mixed-charset substrings are suspect for ROT13/reverse/hex-shift encoding — decompose and identity-hash before giving up; (8) When a CSRF token is bound only to userID (not session), enumeration across userIDs is in scope; (9) New subproduct launches frequently forget the CSRF check entirely — re-run the full 5-variant matrix on fresh surfaces, not just a sample; (10) Dual code paths keyed off __a=1 / format=json / callback / output=ajax often diverge in token enforcement — test both; (11) FP kill: capture the target's success / invalid-token / stripped-token response shapes from a controlled account before scoring any CSRF 200 as 'accepted'; for(;;); prefix, 'invalid_request.php' redirect, and HTML-form echo are the three shapes to baseline.

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: skills2/hunt-csrf, skills2/CSRF (raw cheat-sheet), writeups/processed/ (clickjacking-ui-redressing-attack-*, cross-site-request-forgery-csrf-*, cors-related-issues-cors-to-csrf-attack)

### Shortcut: spoof Origin/Referer with a raw HTTP client first
Many apps that claim CSRF defense only do a naive string check on the incoming
`Origin`/`Referer` header. A raw client (curl, Burp Repeater) can set that header to ANY
value with no real cross-origin page needed — much faster than building a PoC page:
```
POST /profile HTTP/1.1
Origin: https://a-domain-the-app-treats-as-trusted.example
Cookie: <authenticated session>

username=csrf_poc
```
Only build a real cross-origin HTML page when the target does genuine browser-level
SameSite/fetch enforcement that a spoofed header can't satisfy.

### Simple-request content-type matrix (no preflight triggered)
`application/x-www-form-urlencoded`, `multipart/form-data`, and `text/plain` are the three
CORS "simple" content-types a cross-origin HTML form can send without a preflight. A JSON
endpoint is CSRF-resistant only if it REJECTS all three — test `text/plain` with a form
`name`/`value` pair crafted to produce valid JSON on the wire:
```html
<form method="POST" action="https://target.com/api/heartbeat" enctype="text/plain">
  <input type="hidden" name='{"status":"ok","x":"' value='padding"}' />
</form>
<script>document.forms[0].submit()</script>
```

### Real disclosed chains to replicate (2022-2024, modern SameSite-era)
- **Argo CD CVE-2024-22424** — SameSite=Lax is moot once attacker controls ANY sibling
  subdomain of the shared parent; combined with missing `Content-Type` enforcement on a
  JSON API, a `fetch(..., {credentials:'include'})` from `marketing.victim.com` reached
  `argocd.internal.victim.com`'s API.
- **GitLab H1#1122408 ($3,370)** — GraphQL mutations reachable via GET
  (`?query=mutation{createSnippet(...)}`) skip CSRF-token validation entirely when the
  method is GET — a plain `<img src="...">` triggers the mutation.
- **Stripe Dashboard H1#1483327 ($5,000)** — a deploy globally disabled CSRF middleware;
  always retest "previously protected" endpoints periodically, regressions happen.
- **GitHub Enterprise CVE-2022-23732 ($10,000)** — path traversal in the request URL
  (`/setup/api/start/..%2f..%2fadmin%2fusers`) let the router execute the post-traversal
  path while scoping the CSRF-token check to the PRE-traversal path — token check bypassed.
- **HackerOne H1#1727221** — social-account-link CSRF: callback token for OAuth-link was
  not user-bound, so attacker-issued link callbacks completed on the victim's session.
- **Mobile deeplink CSRF** — enumerate exported `scheme://action` custom-URL handlers in
  the Android manifest / iOS Info.plist; opening one from a link/QR code can perform a
  state-changing action using the app's ambient session with zero CSRF token (disclosed
  reports/583987, reports/805073). CSRF is not browser-only.

### Duende BFF (ASP.NET Core SPA backend-for-frontend, 2024-2026 surface)
Duende BFF's antiforgery primitive is a **static, non-user-bound header** `X-CSRF: 1` —
identical for every caller, present only to force a CORS preflight. Three attack classes:
1. Cross-role replay: any same-origin script landing `fetch(..., {headers:{'X-CSRF':'1'}})`
   reaches admin-partition endpoints if the victim's session happens to hold the admin role
   — the header does not distinguish roles.
2. SignalR/WebSocket carve-out: browsers can't send custom headers on a WS upgrade, so
   SignalR hubs are routinely EXCLUDED from BFF antiforgery (`DisableAntiforgery()`) — any
   same-site origin can open the hub with the ambient cookie, no `X-CSRF` needed.
3. Cookie-domain wildcarding (`Cookie.Domain = ".example.com"`) drops `__Host-` protection —
   a subdomain takeover anywhere under that domain becomes session-fixation ATO.
Detect via `curl https://target/bff/user -H 'X-CSRF: 1' -b '<session>'` and inspect
`Set-Cookie` on the login callback for `Domain=` vs `__Host-` prefix.

### Raw bypass cheat-sheet (skills2/CSRF)
- Token validation keyed off method only → changing POST→GET (or method-override via a
  hidden `_method=POST` field on a GET-method form) skips the check entirely.
- Token duplicated in a cookie (double-submit pattern) → if the attacker can set that
  cookie (response-splitting `%0d%0a` into a `Set-Cookie`, or any header-injection primitive),
  set both the cookie and the form field to a matching attacker-chosen value.
- `<meta name="referrer" content="no-referrer">` in the PoC page strips Referer entirely —
  defeats "Referer must be present" checks without defeating "Referer must match".
- Referer validated by substring match only → `history.pushState('','','/?victim.com')` on
  the ATTACKER page makes the Referer contain the victim's domain as a query string.
- Token-not-session-bound test: create two accounts, capture account A's token, submit it
  from account B's session — acceptance means the token isn't session-bound.

### FP / scoring notes from writeups
- Clickjacking-to-CSRF-bypass is a real recognized chain (Google org, multiple reports) —
  when a page both (a) lacks frame protection and (b) has weak/no CSRF token, don't score
  them as two independent low findings; chain them for a higher combined severity.
- `cross-site-request-forgery-csrf-bruteforce-user-ids-via-csrf-to-delete-all-the-users` —
  CSRF on a bulk/admin action scales to mass account deletion; always check whether the
  state-changing endpoint accepts an array/list of target IDs, not just one.
