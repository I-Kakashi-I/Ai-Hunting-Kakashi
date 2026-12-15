# SPA Hidden Backend API Discovery — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
A SPA (React/Vue/Angular/Next/Svelte) is a client to a backend API, and it ships the FULL map of
that API — hosts, routes, sometimes keys — to anyone who views source. The login page being
OAuth/SSO-gated says nothing about whether the API behind it independently validates the token on
every route; auth is frequently enforced on the gateway/login and missing on a route GROUP of the
API. One authorized engagement found an unauthenticated financial API this way that an ASM scan
reporting hundreds of "Criticals" completely missed — this is one of the highest-yield plays in
modern web recon, not a niche technique.

Trigger conditions: target serves a tiny HTML shell + big `/static/js/*.js` or
`/_next/static/*` bundles; a subdomain named `console`/`app`/`dashboard`/`portal`/`admin`/
`panel`/`manage`/`internal`; any `*api*`/`*-api*`/`api.*` host in recon; an OAuth/SSO-gated login
page (the frontend auth tells you NOTHING about whether the API checks tokens — do not skip this
play "because the app needs login", that's exactly when it pays off).

## Testing Checklist
1. Pull the shell + enumerate bundles: `grep -oE '/static/js/[^"]+\.js' index.html` (CRA),
   `grep -oE '/_next/static/[^"]+\.js' index.html` (Next.js), or generic
   `grep -oiE 'src="[^"]+\.js[^"]*"'`. Download every bundle — multi-MB is fine, it's route data.
2. Harvest from bundles: backend API hosts (incl. dev/beta/staging variants — often weaker
   auth), versioned base paths (`/api/v[0-9]+/`), and resource-word ROUTE STRINGS (minifiers
   store routes as quoted string segments like `"account/payment/list"`, NOT full URLs — a naive
   `/api/v*` grep returns nothing). Also grep for secrets but VALIDATE before trusting — most
   `AIza...` keys are Maps/analytics, not Auth.
3. Don't stop at HTML-referenced bundles — lazy-loaded async chunks are named inside
   `main.js`'s chunk map and loaded only at runtime. Grep `[0-9]+:"[a-f0-9]+"` in main.js to
   reconstruct `/static/js/<id>.<hash>.chunk.js` URLs, download, re-harvest. Check
   `asset-manifest.json` if present for the full list.
4. Establish a CONTROL before claiming anything: send an unauthenticated request to an endpoint
   you EXPECT to be protected and capture the correct-rejection shape (`401` /
   `"Missing or invalid authorization header"`). A sibling API/route-group on the same stack is
   the ideal control — a different response there is a real authz gap, not a stack quirk.
5. Test every discovered route family unauthenticated, both common methods, and compare to the
   control:
   - `401`/`"Missing authorization"` → gated correctly, move on.
   - `200` with data → unauthenticated data exposure. Finding.
   - `400 "field X is mandatory"` → request reached business-logic validation WITHOUT an auth
     check → auth bypass; supply the minimal field to confirm.
   - `200` + verbose DB/stack error → reached the data layer unauthenticated; also an SQLi-surface
     signal.
   - Mandatory fields named `is_admin`/`is_internal`/`requested_by`/`role_id`/`account_type` →
     authorization derived from a CLIENT-SUPPLIED parameter — set the privilege flag and
     self-elevate. Critical-class.
6. Pivot: IDs returned by one endpoint (`account_id`, `order_id`, `deal_id`) are the keys other
   endpoints consume — feed into `idor.md`. Test `dev-`/`beta-`/`staging-` variants of the API
   host. Check `Access-Control-Allow-Origin: *` — it compounds any finding (any web origin reads
   it from a victim's browser).
7. Stop at minimum-necessary proof (a handful of records or a `totalCount`) — do NOT enumerate
   the full table; the finding is the absent auth check, not the data volume.

## Technique / Payload Library
```bash
curl -s https://console.target.com/ -o index.html
grep -oE '/static/js/[^"]+\.js' index.html
mkdir bundles
for j in $(grep -oE '/static/js/[^"]+\.js' index.html | sort -u); do
  curl -s "https://console.target.com$j" -o "bundles/$(echo "$j"|tr '/' '_')"
done
B=bundles/*.js
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' $B | sort -u
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $B | tr -d '"' \
  | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u

# Control
curl -s -X POST https://api.target.com/api/users -H 'Content-Type: application/json' -d '{}'
# Unauthenticated sweep
for r in <routes>; do
  curl -s -o /tmp/r -w "[%{http_code}] $r\n" -X POST -H 'Content-Type: application/json' -d '{}' "https://api.target.com/api/v2/$r"
done
```

## Known False-Positive Patterns
- "The app requires login, so the API must be protected." — False; always test the API
  directly, unauthenticated. This is the entire point of the technique.
- "`/api/v1/foo` returned 404, so no API here." — Wrong base or wrong method; try `/api/`,
  `/api/v2/`, POST not GET, and the exact route strings pulled from the bundle (Express's 404
  often echoes the attempted path — use it to calibrate).
- "`AIza` key found → critical secret" — validate first (e.g. `CONFIGURATION_NOT_FOUND` on
  identitytoolkit = not Auth-enabled); most are Maps/analytics keys, not over-claimable.
- Account-creation/write endpoints used "as proof" — never POST a create/signup/upload to
  demonstrate a read-side auth gap; that is a destructive write needing separate authorization.

## Evidence Requirements
- The control request/response (expected 401 shape) + the vulnerable route's request/response
  showing the SAME unauthenticated request pattern returning data or reaching business logic.
- The exact JS bundle URL and grep output that led to the route discovery (so the chain is
  reproducible without re-harvesting).

## Related Writeups
No direct SPA-bundle-harvest writeup matched writeups/index.md by name at time of writing —
this technique is close kin to generic JS-recon writeups already indexed under
`cross-site-scripting-xss-*` and `server-side-request-forgery-ssrf-*` categories where JS-sourced
endpoint discovery was the entry point; re-grep the index for "javascript" / "js file" /
"endpoint" when starting a new SPA target.

## Sources
- skills2/hunt-spa-api/SKILL.md (authorized-engagement source, 1 report)
