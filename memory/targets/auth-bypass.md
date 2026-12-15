# Authentication Bypass — per-class checklist

> Companion to `skills/auth-bypass.md` and the registry. Filled from confirmed
> findings and FPs; keep it current.

## Checklist

1. Map the auth flow: login, session issuance, password reset, MFA, session fix.
2. Test reset flows: host header poisoning, token predictability, token in URL.
3. Test session: cookie flags, session fixation, concurrent session handling.
4. Test rate limiting / credential stuffing defenses (non-destructively).
5. Test MFA: bypass via API path, missing enforcement on sensitive actions.
6. Test default/weak credentials only with explicit approval.

## Confirmed payloads / observations

_(none yet)_

## False-positive patterns

_(none yet — see memory/FALSE_POSITIVE_DB.md)_

## Evidence requirements

- Full auth flow captured: request chain proving the bypass and the protected
  action it enables.

## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Create/append memory/targets/auth-bypass.md sections: 2FA-BYPASS-VARIANTS (reactivation-skips, OTP-destination-swap, status-diff brute, non-expiring confirmation token, successful-request-replay, alternate-submission-path); SSO-SHARED-COOKIE-CHAIN (subdomain-takeover feeds *.tld cookie theft; relay CSRFTOKEN+state-cookie to defeat login-CSRF; post-redirect session cookie survives; IP-binding often missing); SAML-WEAK-VALIDATION (missing Audience, missing NotOnOrAfter, cross-SP replay with Github/other-IdP assertions); PASSWORD-RESET-TOKEN-STRUCTURE (encrypted user:password with static key => `admin:` ciphertext bypass; search prior vendor CVEs for the key); CLIENT-SIDE-LOCKOUT-BYPASS (disabled-class DOM strip + probe every action for missing backend reauth check); OAUTH-FRAGMENT-THEFT (response_type=code,token + referer-based open-redirect chain; mobile app accepts IdP access_token). Ledger reminder: never skip Audience/NotOnOrAfter when testing SAML; always try the alternate-submission-path for any sensitive action requiring MFA.

## Checklist additions from writeups corpus -- 2026-11-05

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Create/append memory/targets/auth-bypass.md sections: 2FA-BYPASS-VARIANTS (reactivation-skips, OTP-destination-swap, status-diff brute, non-expiring confirmation token, successful-request-replay, alternate-submission-path); SSO-SHARED-COOKIE-CHAIN (subdomain-takeover feeds *.tld cookie theft; relay CSRFTOKEN+state-cookie to defeat login-CSRF; post-redirect session cookie survives; IP-binding often missing); SAML-WEAK-VALIDATION (missing Audience, missing NotOnOrAfter, cross-SP replay with Github/other-IdP assertions); PASSWORD-RESET-TOKEN-STRUCTURE (encrypted user:password with static key => `admin:` ciphertext bypass; search prior vendor CVEs for the key); CLIENT-SIDE-LOCKOUT-BYPASS (disabled-class DOM strip + probe every action for missing backend reauth check); OAUTH-FRAGMENT-THEFT (response_type=code,token + referer-based open-redirect chain; mobile app accepts IdP access_token). Ledger reminder: never skip Audience/NotOnOrAfter when testing SAML; always try the alternate-submission-path for any sensitive action requiring MFA.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- devanshbatham-awesome-bugbounty-writeups

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham-awesome-bugbounty-writeups)

Create/append memory/targets/auth-bypass.md sections: 2FA-BYPASS-VARIANTS (reactivation-skips, OTP-destination-swap, status-diff brute, non-expiring confirmation token, successful-request-replay, alternate-submission-path); SSO-SHARED-COOKIE-CHAIN (subdomain-takeover feeds *.tld cookie theft; relay CSRFTOKEN+state-cookie to defeat login-CSRF; post-redirect session cookie survives; IP-binding often missing); SAML-WEAK-VALIDATION (missing Audience, missing NotOnOrAfter, cross-SP replay with Github/other-IdP assertions); PASSWORD-RESET-TOKEN-STRUCTURE (encrypted user:password with static key => `admin:` ciphertext bypass; search prior vendor CVEs for the key); CLIENT-SIDE-LOCKOUT-BYPASS (disabled-class DOM strip + probe every action for missing backend reauth check); OAUTH-FRAGMENT-THEFT (response_type=code,token + referer-based open-redirect chain; mobile app accepts IdP access_token). Ledger reminder: never skip Audience/NotOnOrAfter when testing SAML; always try the alternate-submission-path for any sensitive action requiring MFA.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- ngalongc-bug-bounty-reference

> Distilled from writeups corpus -- 2026-11-05 (source: ngalongc-bug-bounty-reference)

memory/targets/auth-bypass.md: add pattern 'MFA bypass via alternative-method parameter drop — always re-click Try another way / Use backup and fuzz every resulting field for removal, empty, null, duplicate'. Add pattern 'Case-insensitive routing + case-sensitive ACL = /Admin wins'. Add pattern 'Mobile-UA gated admin — some admin surfaces exist only when UA=mobile'. memory/targets/oauth.md (create if missing): 'Referer-based redirect only fires in logged-in state — always test both states', 'Localized/regional hostnames carry independent cookie scopes — use them to isolate attacks', 'Mobile-only endpoints frequently house the only open-redirects on otherwise-hardened sites', 'Fragment survives redirect chains; attacker query-code + victim fragment-code is a stealth exfil pattern'. memory/targets/saml.md (create): 'XSW 1-8 permutations before concluding SAML endpoint is safe', 'NameID XML comments and CDATA at IdP registration time', 'AudienceRestriction + NotOnOrAfter must be checked per SP'. memory/patterns.md: 'When a feature behaves differently for logged-in vs logged-out visitors, test both states explicitly; attackers can and will transition state mid-attack'. 'Any endpoint that accepts a bearer URL parameter (callback_url, redirect_to, next, returnTo) on a mobile-only path is a candidate open-redirect for OAuth chains.'

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: skills2/Authentication, skills2/hunt-auth-bypass (12 disclosed reports), skills2/web2-vuln-classes.
> See also new files: `mfa-bypass.md`, `account-takeover.md`, `credential-attacks.md`, `session-management.md`.

### Legacy-Protocol Matrix — probe these FIRST on any custom-branded login
When a target has a custom branded login UI, the legacy/native-protocol endpoint behind it frequently has
NO rate limit / MFA / CAPTCHA / IP-allowlist even though the branded UI does. Generalizes the WordPress
XMLRPC bypass across stacks:

| Target tech | Legacy endpoint | Native-cred bypass surface |
|---|---|---|
| WordPress | `/xmlrpc.php` (`system.listMethods`, `wp.getUsersBlogs`, `system.multicall`) | Bypasses SSO/MFA/IP-allow on `/wp-login.php`; `system.multicall` batches hundreds of cred pairs per request |
| WordPress REST | `/wp-json/wp/v2/users`, `/?rest_route=/wp/v2/users` | Anonymous user enumeration even with hardened login |
| SharePoint | `/_vti_bin/Authentication.asmx` (SOAP `Login`) | Native Forms-auth cred, FedAuth cookie returned, often zero rate limit — SP-equivalent of WP XMLRPC |
| SharePoint legacy | `/_vti_bin/_vti_aut/author.dll`, `/_vti_bin/owssvr.dll` | FrontPage RPC sometimes still wired to credential validators |
| Atlassian Jira/Confluence | `/rest/auth/1/session` (basic-auth) | Native creds accepted even when Crowd/Atlassian Access SSO enforced on UI |
| Drupal | `/jsonapi/`, `/user/login?_format=json` | Independent of SSO middleware |
| Joomla | `/administrator/index.php?option=com_login`, `/api/index.php/v1/users` | Native creds independent of front-site SSO |
| Exchange/OWA | `/EWS/Exchange.asmx`, `/Microsoft-Server-ActiveSync` | NTLM/Basic bypasses OWA MFA/IP-allow (CVE-2020-0688 / CVE-2021-26855 class) |
| Spring Boot | `/actuator/*`, `/management/*` | Sometimes anonymously enumerable |
| Jenkins/GitLab/TeamCity/Tomcat/WebLogic | `/script`, `/api/v4/users`, `/manager/html`, `/console/login/LoginForm.jsp` | Native creds / PATs looser-scoped than UI session |

Workflow: fingerprint tech stack -> match row -> probe anonymously (200/not-403/404) -> confirm native-cred
format accepted with differential success/fail -> burst 10 reqs same user to confirm NO rate limit/lockout
-> report Critical/High if chainable to ATO.

### Function-Level Access Control (authorization sibling of IDOR)
The sibling-function rule: if 9 endpoints under a path enforce auth/role middleware, the 10th that doesn't
is the bug. `/api/admin/users` has middleware, `/api/admin/export` or `/api/admin/delete` often doesn't.
Grep for anti-patterns: a route family where only one handler lacks the `authenticate, authorize('admin')`
middleware chain its siblings all have, or where the check is client-side only (`if (user.role==='admin') showAdminButton()`)
with no matching server-side gate on the POST handler. Replay every privileged endpoint from a regular
authenticated session AND from no session. A 200 (or differential vs siblings' 403) = broken FLAC.
Real paid example: HackerOne TrustHub `POST /graphql` TrustHubQuery had no authz check — regular user read all vendors' data (CVSS 8.7 High).

### SAML payloads (signature stripping / XSW / comment injection)
```python
# Strip signature entirely from a captured SAMLResponse
import base64, re
saml_xml = base64.b64decode("BASE64_FROM_BURP").decode()
stripped = re.sub(r'<ds:Signature.*?</ds:Signature>', '', saml_xml, flags=re.DOTALL)
print(base64.b64encode(stripped.encode()).decode())
```
```xml
<!-- XML comment injection to confuse NameID parsing -->
<NameID>attacker@evil.com<!---->.victim@company.com</NameID>
```
Disclosed cases: GitHub Enterprise SAML XSW parser-differential (CVE-2025-25291/25292, H1 #2579939, max bounty);
GitHub Enterprise signature bypass on encrypted assertions (CVE-2024-4985, CVSS 10.0); Uber SAML auth bypass
on uchat.uberinternal.com ($8,500); Uber OneLogin bypass via WP XMLRPC ($7,000); Slack SAML confused-deputy
cross-IdP assertion reuse ($3,000); HackerOne SAML domain-enforcement bypass via trailing control char (2024).
Root causes to probe for: `wantAssertionsSigned: false`, SP doesn't validate signature at all (send unsigned
assertion), different XML parsers used for signature-check vs business-logic read (XSW class).

### Cross-portal / shared-backend token reuse
```bash
TOKEN=$(curl -s -X POST https://partners.target.com/login -d 'email=attacker@test.com&password=pass' -c cookies.txt | grep -o 'token=[^;]*')
curl -s https://admin.target.com/dashboard -H "Authorization: Bearer $TOKEN" -H "Cookie: $TOKEN"
```
Partner/reseller portals often share a session/JWT-secret backend with the main admin portal — test if a
lower-trust token is accepted in a higher-privilege context (trust-inheritance bug).

### Duende BFF (ASP.NET Core BFF pattern) token-confusion family (2024-2026 surface)
If target uses `Duende.BFF.Yarp`: a route marked `TokenType.UserOrClient` falls back to a client-credentials
(M2M) token when unauthenticated — that M2M token often has BROADER scope than any user token. Hit the route
with no cookies; if the proxy forwards the M2M token downstream, unauthenticated privilege escalation.
Also check `GET /bff/user` — returns full claim set (sub, sid, email, custom claims) gated only by session
cookie + `X-CSRF: 1`; valuable recon, and an auth-state oracle if `AnonymousSessionResponse=Response200`.
Cookie `Domain=.example.com` (shared across app./admin.) drops `__Host-` protection — combine with a
subdomain takeover to write a forged session cookie that the victim's next visit to the main app adopts.
Adjacent confirmed CVE: CVE-2024-51987 (Duende.AccessTokenManagement.OpenIdConnect token-confusion after refresh).

### Mass role-escalation via JS string search (raw tip, Twitter corpus)
Register account -> intercept the response showing `"role":"ROLE_USER"` -> pull the app's JS bundles ->
grep for the privileged role string (`role`, `ROLE_`, `is_admin`, `permission`) to find the exact alternate
value (e.g. `ROLE_ADMIN`/`admin_role`) the backend actually expects -> Burp match-and-replace that value
into every subsequent request/response -> re-check `/api/me` for the escalated role actually taking effect
server-side (not just reflected). FP guard: confirm the role value change produces real server-side access
to a privileged endpoint, not just a client-rendered admin button.

### Default-credential dashboard recon (raw tip)
Shodan dork `ssl:"<target-brand>" http.title:"dashboard"` (or `"login"`) to surface exposed admin panels,
then try `admin:admin`, `admin:password`, or vendor-documented defaults. PeopleSoft: `PSADMIN:PSADMIN`,
`PS:PS`, `PSEM:PSEM`, Google dork `intitle:"Oracle+PeopleSoft+Sign-in"`.

### Framework-specific auth bypass patterns (ProjectDiscovery Neo 22 zero-days, 2026-03)
- [ ] **Koa.js query-string regex bypass:** If auth middleware checks `ctx.request.url` (which
  includes the query string) with a regex exemption (e.g. `/webhooks/`), append
  `?/webhooks/trigger` to any protected path to bypass JWT/role/CSRF checks. (CVE-2026-31816,
  Budibase, CVSS 9.1)
- [ ] **Hardcoded fallback JWT secrets:** Check `.env.example` for missing secret vars. If the
  app falls back to a hardcoded secret when the env var is unset, forge tokens with the default.
  (CVE-2026-31975, ClaudecodeUI, CVSS 9.8)
- [ ] **WebSocket auth-at-upgrade-only:** If `verifyClient` checks JWT only at WebSocket upgrade
  but the shell/command handler doesn't re-verify per message, a forged upgrade token grants
  permanent access. (CVE-2026-31975)
- [ ] **Platform-mode auth skip:** Look for alternate authentication paths (platform mode, service
  accounts, API keys) that assign a valid identity without real auth. (CVE-2026-31975)
- [ ] **Mass assignment privilege escalation:** On write endpoints, add extra fields like `role`,
  `isAdmin`, `permissions` to the request body. (CVE-2026-31836, Checkmate)

### Gate 0 — three questions before reporting auth-bypass
1. What can the attacker DO right now? Must be: authenticate as another user, authenticate without valid
   creds, or elevate to admin. "Partial info disclosure" is not auth bypass.
2. What does the victim LOSE? Concrete asset (ATO, admin access, cross-tenant data, privileged API) — not
   an abstract "security control bypass".
3. Reproducible in 10 minutes from a fresh browser/session? If it needs a special precondition you can't
   recreate (a specific victim's live session, a timing window), it needs more work before reporting.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: vaishnavbaraskar.netlify.app "Broken Authentication: Uncovering Twitter's
> OAuth Vulnerability" (clean fetch, but published article has no raw request/response
> evidence — treat as a methodology template to replicate firsthand, not verified
> ground truth).

- **Differential testing across "sibling" endpoints is the highest-signal technique.**
  The bug was first spotted by noticing two endpoints that *should* enforce identical
  auth rules (`settings.json` vs `verify_credentials.json`) behaved differently under
  the same malformed-signature input. Always test a cluster of related endpoints with
  the same broken credential, not just one.
- **Grade auth strictness as a spectrum, not a boolean.** Classify each endpoint as
  strict / no-validation / partial / token-required-but-signature-optional — this
  surfaces the weakest link across a whole API surface instead of relying on one lucky
  hit.
- **Minimal-credential fuzzing ladder:** walk credentials down from full/valid →
  consumer-key-plus-invalid-signature → consumer-key-only (no token at all). Where the
  behavior changes tells you exactly where the auth check actually lives in the
  validation chain.
- **Build a small repeatable harness before claiming the finding.** A scripted pass that
  replays the minimal-credential header across several endpoints and logs status +
  response turns a one-off anomaly into a reproducible, defensible report — matches our
  FP-gate replay-2x requirement.
