# CORS — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-cors.md for the full playbook.

## Entry points to check
- [ ] Every authenticated API endpoint returning sensitive data (profile, billing, admin)
- [ ] Endpoints behind cookie-based (ambient) authentication specifically — bearer-token-in-header
      auth is not automatically attached cross-origin by the browser
- [ ] Preflighted (OPTIONS) requests — check what the preflight allows vs. what the actual
      response headers allow (they sometimes diverge)
- [ ] `postMessage` listeners that don't validate `event.origin`

## Quick tests
- [ ] Send `Origin: https://attacker.test` and check if it's reflected in
      `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true`
- [ ] Test `null` origin (sandboxed iframe / file:// context)
- [ ] Test subdomain-regex bypass patterns: unanchored (`evil-target.com`), unescaped dot
      (`targetXcom`), prefix-only match (`target.com.attacker.test`)
- [ ] Confirm in an actual browser PoC (fetch with `credentials: 'include'` from a real
      cross-origin page) that the response body is actually readable — header inspection alone is
      not proof

## Red flags that mean "stop and go deep"
- [ ] Arbitrary-origin reflection + `Allow-Credentials: true` + the endpoint returns data gated by
      a COOKIE session (not just a bearer token)
- [ ] Regex-based origin allowlist that's unanchored or missing escaped dots

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Arbitrary-origin reflection on endpoints that are public/unauthenticated anyway — credentialed
  read of non-sensitive data has no real impact
- Auth is bearer-token-in-header only (no ambient cookie) — the browser never attaches the token
  cross-origin automatically, so the "vulnerable" CORS config isn't actually reachable by a victim

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

### What actually pays (read first)
CORS pays High ONLY when an attacker-controlled origin can perform a CREDENTIALED cross-origin
read of sensitive authenticated data, proven in an actual browser. Two hard rules kill most
"findings" before you even open a browser:
- `Access-Control-Allow-Origin: *` CANNOT be combined with credentials — the browser refuses to
  expose the response body for a `credentials:'include'` request. Wildcard-only = not
  credential-exploitable (Informational/Low unless the data is sensitive unauthenticated).
- `Access-Control-Allow-Credentials: true` alone proves nothing — it matters only paired with your
  reflected origin AND a readable cross-origin body.

### Subdomain-regex bypass — match the payload to the exact flaw (common mistake)
| Server regex (intent: trust `*.target.com`) | Flaw | Working bypass origin |
|---|---|---|
| `^https?://.*\.target\.com$` | none (escaped dot + end-anchor) | no simple bypass — try subdomain-takeover instead |
| `^https?://.*target\.com$` | missing dot separator | `https://eviltarget.com` |
| `^https?://.*\.target\.com` | missing end-anchor `$` | `https://x.target.com.evil.com` |
| `^https?://target\.com` | prefix-only, no `$` | `https://target.com.evil.com` |
| unescaped dot (`.*.target.com$`) | `.` = any char | `https://targetXcom.evil.com` style |
Sending `target.com.evil.com` against a correctly end-anchored escaped-dot regex is a wasted,
invalid test — classify the regex flaw class first.

### Additional checks
- [ ] Trusted-insecure-origin: if ACAO reflects/allows ANY `http://` origin (even a correctly
      in-scope one) with ACAC:true, a network attacker on that cleartext host can MITM-inject a
      page that reads the authed cross-origin body — no regex flaw needed, the plaintext scheme
      itself is the flaw. Real only if no HSTS-preload on that host.
- [ ] Pre-flight (OPTIONS) gating: does `Access-Control-Allow-Methods`/`-Allow-Headers` reflect
      whatever you request? If so, a malicious origin can drive state-changing `PUT`/`DELETE`
      with custom headers — chain to CSRF-style writes. Never assume the OPTIONS result equals the
      real GET/POST result — test both; curl ignores CORS entirely so this must be browser-proven.
- [ ] Null-origin trust via a sandboxed iframe (`sandbox="allow-scripts"`, no `allow-same-origin`)
      or a `data:`/redirect-chain final hop — emits `Origin: null`.
- [ ] `postMessage` handlers: `grep -rn "addEventListener('message'" --include=*.js | grep -v '.origin'`
      — weak checks to flag: `.indexOf("target.com")>-1`, `.endsWith("target.com")`,
      `.startsWith("https://target")`, or no check at all. Separate bug class from HTTP CORS —
      impact is DOM-side (see xss.md for exploitation depth).

### Browser PoC requirement (mandatory, curl is not proof)
```html
<script>
fetch("https://TARGET/api/me", {credentials:"include"}).then(r=>r.text())
  .then(d=>{ /* show d; this is the proof */ })
  .catch(e=>{ /* BLOCKED = not a finding regardless of what curl showed */ });
</script>
```
If the fetch throws/logs BLOCKED, the browser refused the read — not a valid finding even if curl
showed a reflected header.

### Related writeups
`cors-related-issues-full-account-takeover-through-cors-with-connection-sockets.md`,
`cors-related-issues-cors-misconfiguration-leading-to-private-information-disclos.md`,
`cors-related-issues-think-outside-the-scope-advanced-cors-exploitation-technique.md`,
`cors-related-issues-pre-domain-wildcard-cors-exploitation.md` — real prefix/pre-domain regex
bypass examples matching the table above.

### Sources
skills2/hunt-cors/SKILL.md, writeups/index.md grep.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: portswigger.net "Exploiting CORS Misconfigurations for Bitcoins and
> Bounties" by James Kettle (clean fetch).

- **The single highest-signal recon step for this whole class:** send a custom/arbitrary
  `Origin` header and see whether it's reflected verbatim into
  `Access-Control-Allow-Origin`, tested both with and without
  `Access-Control-Allow-Credentials: true` present. This one manual step exposes dynamic
  (request-derived) ACAO generation, which Kettle calls "the single most common CORS
  vulnerability" — and it's easy for other hunters to miss since the headers only appear
  conditionally (when an Origin header is sent). Don't assume "this program already has a
  bounty, so the obvious bugs are found" — look specifically for what others would miss.
- **Once reflection is confirmed, don't stop — map exactly how permissive the match
  logic is** by varying the Origin value systematically: arbitrary domain (full bypass),
  suffix match (`evil-advisor.com` accepted because it ends in `advisor.com`), prefix
  match (`btc.net.evil.net` accepted because it starts with `btc.net`), the literal
  string `null` (reachable via a sandboxed `data:` URI iframe — some sites whitelist it
  defensively or by default), parser-breaking characters (backtick, underscore — some
  sites parse Origin as a URL rather than doing plain string comparison, and browsers
  differ in how they handle malformed Origin URLs), blanket subdomain trust (including
  nonexistent/third-party-hosted subdomains), and protocol downgrade trust (HTTPS site
  also trusting `http://` origins — active-MITM-exploitable, bypasses HSTS/secure
  cookies).
- **Always check for `Vary: Origin` alongside dynamic ACAO.** Its absence is a second,
  often-overlooked bug that unlocks cache-poisoning variants: server-side (CRLF-inject a
  `Content-Type: charset=UTF-7` into the Origin value to poison a shared/reverse-proxy
  cache) and client-side (reflect an unencoded custom header like `X-User-id` plus
  `ACAO: *`, relying on the victim's own browser HTTP cache to later serve the poisoned
  response on direct navigation).
- **Turn a raw reflected-header signal into real impact before reporting:** build an
  actual credentialed `XMLHttpRequest`/`fetch` PoC against a sensitive endpoint (e.g. an
  API-key-returning route) and reason through the full downstream chain (key theft →
  disable 2FA/notifications → account takeover/fund theft) rather than stopping at "the
  header is reflected."
