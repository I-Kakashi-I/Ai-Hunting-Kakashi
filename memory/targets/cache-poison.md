# Cache Poisoning — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-cache-poison.md for the full playbook.

## Entry points to check
- [ ] Any CDN/reverse-proxy-fronted page that's actually cacheable (check `Cache-Control`,
      `Age`, `X-Cache` headers on a baseline request)
- [ ] Pages that reflect `Host`, `X-Forwarded-Host`, or other headers into the rendered HTML
      (canonical links, absolute asset URLs, redirect targets)
- [ ] Web Cache Deception candidates: sensitive authenticated pages with a cacheable-looking
      static-extension suffix (`/account/settings/nonexistent.css`)
- [ ] Any unkeyed input (header/cookie not part of the cache key) that influences the response body

## Quick tests
- [ ] Inject a unique marker via `X-Forwarded-Host`/`Host` and request twice, checking for an
      `X-Cache: HIT` on the second request carrying the poisoned marker
- [ ] Two-identity confirmation: poison as "attacker" session, then fetch the SAME cached URL from
      a clean, different session/IP — verify the clean request receives the poisoned response
- [ ] Web Cache Deception: append a static-looking path suffix to an authenticated endpoint and
      check whether the CDN caches the personalized response for other users
- [ ] Check cache-key configuration (does it vary by header X but the app's output also varies by
      header X — a mismatch here is the root cause of unkeyed-input poisoning)

## Red flags that mean "stop and go deep"
- [ ] A clean, second-identity request receives a response containing attacker-controlled content
- [ ] `X-Cache: HIT` (or provider equivalent) appears on a response that reflects an unkeyed input

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Reflection confirmed but the specific path is NOT actually cacheable (no `HIT` ever observed,
  `Cache-Control: no-store` present) — reflection alone without proven caching is not poisoning
- Poisoning reproduces only within the SAME session/identity (not a real cross-victim issue) —
  always run the two-identity confirmation before reporting

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: skills2/hunt-cache-poison (10 disclosed H1/research reports). No direct
> cache-poisoning writeup matched in writeups/index.md at time of writing — see
> `memory/targets/open-redirect.md` and `memory/targets/host-header-injection.md` for
> adjacent-chain writeups (host-header injection feeds this class directly).

### Attacker model
Two distinct attack shapes share this surface: (1) **password-reset / host-header poisoning**
— app trusts `Host`/`X-Forwarded-Host` to build a link that is emailed or rendered, independent
of caching; (2) **web cache poisoning proper** — an unkeyed input (header/cookie/param not part
of the cache key) reaches the response body, and the CDN/reverse-proxy stores and replays that
response to OTHER users. Distinct from Web Cache Deception (WCD), where the attacker tricks the
cache into storing a VICTIM's own private response (fake static extension on an authenticated
route) rather than injecting attacker content.

### Checklist additions
1. Map the caching layer first: two identical GETs, diff `Age`/`X-Cache`/`CF-Cache-Status`/`Via`.
   No increment on `Age` and no `HIT` ever observed = likely not cacheable; downgrade the whole
   class to low-priority for that endpoint.
2. Discover unkeyed headers systematically (Param Miner "Guess headers" is canonical) — don't
   stop at `X-Forwarded-Host`: `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`,
   `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Scheme`, `True-Client-IP`.
3. Append a cache-busting query param (`?cb=$RANDOM`) when probing reflection so the probe lands
   on a fresh cache key — do not poison the real, victim-shared key before you've confirmed
   reflection. Client `Cache-Control: no-cache` does NOT skip storage (RFC 7234: it requests
   revalidation only) — most CDNs ignore it on cacheable assets regardless.
4. Web Cache Deception: append fake static extensions to authenticated/dynamic routes —
   `/account/profile.css`, `/dashboard/settings.jpg`, `/path;foo.css`, `/path%2e%2ecss` — then
   fetch the SAME URL unauthenticated/from a second identity and check whether the private
   response comes back.
5. Test error-response caching as a DoS vector: force a 4xx/5xx with a malformed `Host` or
   oversized header, then check if the error gets served to clean requests.
6. `Origin` header is also a candidate unkeyed input — test whether it's reflected into
   `Access-Control-Allow-Origin` and then cached (a cached permissive ACAO enables cross-user
   credentialed reads; a cached `null`/attacker ACAO is a cache-DoS for CORS). Disclosed:
   HackerOne #591302.
7. Validate ALWAYS with a second identity/IP fetching the same URL with NO poison headers —
   if only the attacker's own browser/session sees the effect, it's not poisoning (see Gate 0
   below).

### Bypass ladder (when the obvious header is blocked/stripped)
- Less-common header variants (`X-Host`, `X-Forwarded-Server`, `Forwarded: host=evil.com`)
- Header value encoding (`X-Forwarded-Host: evil%2ecom`) and case variation
  (`x-forwarded-host`)
- HTTP Request Smuggling to deliver poison headers past a WAF that strips them at the edge,
  straight to the cache backend (CL.TE/TE.CL desync → poisoned entry under the victim's normal
  URL) — see `memory/targets/http-smuggling.md`
- HTTP Parameter Pollution on the cache key: `?legit=1&param=evil` cached under the full query
  string while the victim requests `?legit=1` and gets served the poisoned variant anyway if the
  cache key normalization differs from the app's parameter parsing

### Disclosed reference cases (for calibration, not to cite verbatim in a report)
- Shopify — X-Forwarded-Host poisoning, single request, multi-host blast radius (H1 #977851,
  2020, $1,300→$6,300)
- HackerOne itself — X-Forwarded-Port poisoned a cached 301 redirect to port 1, breaking access
  for all users (H1 #409370, 2018, $2,500)
- GitLab — `X-HTTP-Method-Override: HEAD` caused an empty HEAD body to overwrite the cached GET
  entry for static JS assets (H1 #1160407, 2021, $2,500 — DoS normally OOS, paid for novelty)
- PayPal — classic Omer Gil WCD: `/myaccount/home/foo.css` served full authenticated account
  page, cached ~5h (2017, $3,000, PortSwigger Top-10 2017 #2)
- Cloudflare — Cache Deception Armor bypass via `.avif` (extension allowlist was incomplete,
  H1 #1391635, 2022)
- Akamai (PayPal/Airbnb/Goldman Sachs) — hop-by-hop header smuggling (`Connection:
  Content-Length`) caused request desync → smuggled response cached globally at the edge
  (2022, >$50K combined across programs)
- James Kettle/PortSwigger "Gotta cache 'em all" (2024) — path-normalization disagreements
  between cache and origin across Cloudflare/Fastly/GCP enable WCD at scale

### FP traps (additional to existing)
- A permissive-looking unkeyed header that IS part of the cache key (`Vary: X-Forwarded-Host`
  correctly set) — confirm the `Vary` header is actually honored by the CDN, not just present
  (Cloudflare has historically stripped/ignored `Vary` on some asset classes).
- Reflection into a response that is itself `Cache-Control: private` AND the CDN is confirmed to
  respect `private` for that route class — check for an adjacent cacheable endpoint reflecting
  the same data before concluding "not exploitable."

### Chain value
Cache poisoning is a severity multiplier: it turns a self-only reflected XSS into stored XSS for
every visitor hitting that cache edge (chain: poisoned `<script src="//evil.com/x.js">` persists
for the full `max-age`). It also turns authenticated-page leaks (WCD) into unauthenticated ATO.
Always ask whether a "low" finding elsewhere (open redirect, header injection, reflected XSS)
becomes "critical" once cached and replayed.

### Trending additions -- 2026-11-09 -- web research
Aug 2025 reporting describes WCD "delimiter confusion" as a distinct bypass worth adding to the
fake-extension list above: characters the CACHE ignores but the ORIGIN still processes — `;`, `#`,
and encoded slashes (`%2F`) — e.g. `/account/settings;foo.css` or `/account/settings%2F..%2Fcss`
where the cache keys on the trailing `.css`-looking segment but the origin routes on the part
before the delimiter. Combine with traversal tokens (`../`) for a second normalization-mismatch
axis. No new CVE/product attached to this report — treat as a technique variant, not a specific
target signal.

### Sources
- skills2/hunt-cache-poison/SKILL.md (10 disclosed reports: Shopify, HackerOne, GitLab, PayPal,
  Cloudflare, Akamai/PayPal/Airbnb/Goldman Sachs, PortSwigger research)
- Trending section (web, accessed 2026-11-09): [New Cache Deception Attack Exploits Miscommunication Between Cache and Web Server](https://gbhackers.com/new-cache-deception-attack-exploits/).
