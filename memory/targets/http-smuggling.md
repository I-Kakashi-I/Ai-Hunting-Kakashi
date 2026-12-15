# HTTP Request Smuggling — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-http-smuggling.md for the full playbook.

## Entry points to check
- [ ] Any target behind a front-end proxy/CDN + distinct backend (common with most production
      setups — always worth a baseline check)
- [ ] Endpoints that accept both `Content-Length` and `Transfer-Encoding` headers
- [ ] Load balancers or WAFs in front of an app server with a known HTTP/1.1 parsing quirk
- [ ] HTTP/2-to-HTTP/1.1 downgrading gateways (H2.CL / H2.TE variants)

## Quick tests
- [ ] CL.TE probe: front-end trusts `Content-Length`, back-end trusts `Transfer-Encoding`
- [ ] TE.CL probe: the reverse
- [ ] Time-delay confirmation technique: smuggle a request with a deliberately slow/incomplete
      follow-up, observe front-end timeout behavior on the NEXT normal request
- [ ] Differential-response technique: smuggle a request that should 404, see if the following
      victim-context request gets an unexpected response
- [ ] H2 downgrade-specific smuggling if the target negotiates HTTP/2 at the edge

## Red flags that mean "stop and go deep"
- [ ] A smuggled request measurably desyncs the connection (next response is for the WRONG request)
- [ ] Front-end and back-end disagree on request boundary with identically crafted ambiguous
      `Content-Length`/`Transfer-Encoding` headers

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Apparent desync that's actually connection reuse/keep-alive artifacts from the TESTING TOOL
  itself (stale pooled connection) rather than a real front/back-end parsing mismatch — always
  reproduce on a fresh connection before concluding smuggling works
- Timing delay explained by normal backend processing load, not an actual smuggled pending request

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

### 2026 target-suitability reality check (fingerprint before investing time)
Classic CL.TE/TE.CL is largely dead against RFC-9112-strict modern proxies. Fingerprint the
front-end first: `curl -sI https://target/ | grep -i Server:`.

| Front-end | CL.TE | TE.CL | H2.CL/H2.TE | Notes |
|---|---|---|---|---|
| Nginx >=1.21, Caddy 2.x, Envoy >=1.20 | NO | NO | partial | RFC-strict, rejects CL+TE with 400 |
| HAProxy <=2.4 | YES | YES | - | CVE-2021-40346 |
| AWS ALB + specific upstream | partial | partial | YES | several disclosed-paid 2022-2024 |
| Cloudflare -> S3/Lambda chains | - | - | YES | H2-downgrade remains viable |
| Older F5 BIG-IP (TMM<16), Citrix ADC (old firmware) | YES | varies | - | vendor advisories |
| Apache mod_proxy_ajp -> Tomcat | - | - | - | CVE-2022-26377: HTTP->AJP cross-protocol desync reaches internal AJP admin/status paths |
| Custom Python/Go proxies | YES | YES | - | frequently miss RFC enforcement |

- H2.CL/H2.TE (HTTP/2-downgrade) is the **modern dominant vector** against CDN+origin stacks —
  most 2024-2026 topologies downgrade H2 client-facing to H1.1 at origin. Use tools that send raw
  H2 frames (Burp's HTTP Request Smuggler extension, `h2csmuggler`, `smuggler.py`); plain curl/raw
  sockets send the wrong protocol entirely against an H2-fronted target and will false-negative.

### High-value chain: the "collector gadget" (mass credential harvesting, no victim interaction)
Instead of blind queue poisoning, smuggle a request aimed at a backend handler that **echoes the
full request** (a search endpoint reflecting headers, a redirect mirroring the request line). The
next victim's `Cookie`/`Authorization`/`X-Access-Token` headers get attributed to your smuggled
request, and the reflecting handler returns them in a response *you* read. Repeatable on a busy
keep-alive socket — harvests live credentials from arbitrary users at scale, including through a
CDN when the CDN<->origin hop desyncs. Chains directly to account-takeover.md.

### Mandatory pre-severity gate
The smuggled-request effect MUST land on a request issued by a **different client/session**, not
your own follow-up request. A timing delta observed only in your own browser/tool is parser
disagreement, not exploitable smuggling — do not claim Critical on that alone.

### Related writeups
- `cross-site-scripting-xss-reflected-xss-with-http-smuggling.md` — smuggled request body
  containing a reflected payload rendered into the next victim's response (no URL param needed).
- `sql-injectionsqli-bypassing-host-header-to-sql-injection-to-dumping-database-an.md` — Host
  header reaching a backend SQL context after a front/back routing mismatch; useful cross-check
  against host-header-injection.md.

### Trending additions -- 2026-11-09 -- web research (PortSwigger Top 10 2025 + live advisories)

- **HTTP/2 CONNECT as an SSRF/port-scan primitive (PortSwigger Top 10 2025, #9).** If a server
  accepts the `CONNECT` method over an HTTP/2 stream, the binary-framed multiplexing lets you open
  a tunnel to an internal host:port through the same connection — a distinct primitive from
  classic desync, usable for internal port-scanning and SSRF even when CL.TE/TE.CL is fully
  patched. Test: send an H2 `CONNECT :authority: 169.254.169.254:80` style request and look for a
  successful tunnel rather than a method-not-allowed response.
- **QUIC/HTTP-3 -> HTTP/2 cross-protocol desync (CVE-2026-33555, HAProxy).** A standalone QUIC FIN
  frame with no corresponding stream-close validation let an attacker smuggle a full HTTP/3 request
  into a victim's HTTP/2 session on the same backend connection — the first disclosed HTTP/3-level
  (not just H2-downgrade) smuggling bug. Patched in HAProxy 3.3.6/3.2.15/3.0.19/2.8.20/2.6.25. Any
  target fronting HTTP/3 at the edge with HAProxy (or another QUIC-terminating proxy) behind it is
  now worth a version check before assuming "modern protocol = safe."
- **Chunk-extension parsing desync (CVE-2025-55315, F5).** Front-end and back-end disagree on where
  a chunk-size line's *extension* (the part after `;` on a chunked-encoding size line) ends —
  still classic HTTP/1.1, but a fresh parser-level bug distinct from the CL/TE table above. Add
  "chunk extension with ambiguous terminator" to the standard CL.TE/TE.CL probe set when the
  front-end table above shows "RFC-strict" (these can still be vulnerable to extension parsing,
  not just CL/TE confusion).
- Net effect: classic CL.TE/TE.CL is dying on RFC-strict stacks, but request smuggling as a CLASS
  is not — it's moving up a layer (H2 CONNECT tunneling, QUIC-level framing bugs, chunk-extension
  edge cases). Fingerprint protocol version/proxy software FIRST, then pick the matching technique
  from this file rather than defaulting to the 2019-era CL.TE probe.

### 2026 breakthrough: 0.CL attack class + Expect-based desync (PortSwigger, $350k+ total)

**0.CL (front-end ignores Content-Length, back-end trusts it):**
- Front-end forwards only headers, back-end waits for body → deadlock
- **Break deadlock with early-response gadgets:** nginx static files, IIS `/con` device name,
  server-level redirects. Apache has no viable gadget (closes on error)
- **Double desync:** 0.CL poisons connection → next request becomes CL.0 → inject prefix into
  victim's request. The "append-at-end" offset trick: smuggled request starts early, proxy-appended
  headers land inside a dummy header value
- **Detection:** Use HTTP Request Smuggler v3.0 (Burp). V-H and H-V discrepancy probing via
  mangled/duplicated Host headers. Status codes meaningless — only response differences matter
- Bounties: EXNESS $7,500, ~10 simple 0.CL findings total $21,645

**Expect: 100-continue as desync primitive:**
- Splits request into header-then-body phases; many proxies mishandle the two-phase flow
- **Memory disclosure:** Multiple servers leaked other requests' data including Bearer tokens
- **Response header removal bypass:** Interim 100 Continue + full header block bypasses front-end
  header stripping (demonstrated on Netlify — exposed internal headers)
- **0.CL via vanilla Expect (T-Mobile):** $12,000
- **0.CL via obfuscated Expect (GitLab):** Response queue poisoning, ~27k requests to steal user
  vulnerability report video, $7,000
- **CL.0 via Expect (Netlify CDN):** Stole auth tokens from other Netlify customers
- **CL.0 via obfuscated Expect (Akamai):** CVE-2025-32094, cross-site responses,
  Akamai 74 bounties ~$221,000, hotfix took 65 days

**Cloudflare H2.0 desync (Wannes Verwimp):** Internal desync within Cloudflare infrastructure,
cache poisoning across 24M+ sites, $7,000. Remove cache-buster = poisoning works.

**Practical checklist additions:**
- [ ] 0.CL probe: Does the front-end ignore Content-Length entirely? Send CL + body, check if
      front-end forwards only headers (504 timeout = likely 0.CL deadlock, look for gadgets)
- [ ] Early-response gadget hunt: nginx static files, IIS /con, server redirects
- [ ] Expect: 100-continue probe: Send Expect header, check for memory leaks or header bypass
- [ ] Obfuscated Expect: `Expect: y 100-continue` and similar variants
- [ ] Response queue poisoning via dangling byte (missing last byte of smuggled request body)
- [ ] CL.0 via HTTP/1.0 + Transfer-Encoding: gzip (NOT chunked) — targets F5 BIG-IP specifically
- [ ] CL.0 via multipart/byteranges Content-Type — 200+ sites found vulnerable
- [ ] Dual-matching Content-Length headers (two identical CL values → some servers treat as zero)
- [ ] Prefer CL.0 over TE.CL for V-H targets (less WAF interference)
- [ ] Use OPTIONS instead of GET when front-end rejects bodies on GET

### Sources
skills2/hunt-http-smuggling/SKILL.md, skills2/web2-vuln-classes/SKILL.md (§17), writeups/index.md grep.
Trending section sources (web, accessed 2026-11-09):
- [Top 10 web hacking techniques of 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025) — #9 HTTP/2 CONNECT.
- [HAProxy HTTP/3 -> HTTP/1 Desync (CVE-2026-33555)](https://r3verii.github.io/cve/2026/04/14/haproxy-h3-standalone-fin-smuggling.html) — standalone QUIC FIN cross-protocol smuggling.
- [New HTTP Smuggling Attack Technique](https://cybersecuritynews.com/http-smuggling-attack/) — CVE-2025-55315 chunk-extension smuggling (F5).
