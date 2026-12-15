# XS-Leaks (Cross-Site Leaks) — vuln-class knowledge base

> Distilled 2026-11-09 from live web research (trending-techniques sweep). Reference material
> only — NOT a confirmed finding. Promote any specific instance through the normal
> Exploitability Gate (AGENTS.md §10) before reporting.

## Attacker Model

XS-Leaks are browser-side-channel attacks: a malicious page the victim merely VISITS (no stored
XSS, no CSRF token needed) observes some OBSERVABLE DIFFERENCE in how the browser handles a
cross-origin resource depending on the victim's authenticated state or private data — timing,
frame count, error vs success event, response size via a side channel (compression ratio, ETag
length), or navigation behavior. The attacker never reads the response body directly (same-origin
policy still holds) — they infer a boolean or small-cardinality fact: "is this user logged in",
"does this search return results", "is this user a member of org X". Distinct from reflected/
stored XSS (no injection needed) and from CSRF (no state change needed — these are READ-only
inference attacks). PortSwigger's Top 10 Web Hacking Techniques of 2025 ranked a cross-site
ETag-length leak (#8) highly, confirming this class is still actively yielding novel techniques.

## Testing Checklist

1. Identify every cross-origin-embeddable resource on the target that behaves differently based
   on auth state or a query parameter reflecting private data: redirects (auth vs no-auth), page
   title, frame count, number of elements rendered, HTTP status code, Content-Length/caching
   headers, response time.
2. Cross-origin redirect leak: does the target redirect differently (to a login page vs to
   content) depending on whether the victim is authenticated? Count redirects via
   `window.open` + `postMessage`/`onload` timing from an attacker page.
3. Frame-counting leak: `window.open(url).length` (number of child frames) often differs between
   an authenticated dashboard (many frames) and a login redirect (one frame) — classic, cheap,
   still works on many targets that haven't hardened frame-ancestor/COOP.
4. ETag/Cache-length leak: if a search/filter endpoint's response is cacheable and its ETag or
   Content-Length is derivable cross-origin (via a `<link rel=prefetch>` + Resource Timing API,
   or via a compression-oracle technique), different result-set sizes (0 results vs N results)
   produce measurably different ETags/lengths — binary-search the leak to recover a secret
   substring or confirm/deny a private fact about the victim.
5. postMessage leak: does the target `postMessage` sensitive data to `*` (any origin) rather than
   a specific origin? Grep JS bundles for `postMessage(` calls and check the target-origin arg.
6. Error-event leak: `<script src="https://target/api/data?id=X">` — does `onerror` vs `onload`
   fire differently depending on whether `id=X` exists/belongs to the victim (valid JSON executes
   as a script and may error differently than invalid JSON/an auth-redirect HTML page)?
7. Check COOP/COEP/CORP/Cross-Origin-Resource-Policy headers — their ABSENCE is often the root
   enabler for several of the above (no process-isolation boundary to block the side channel).
8. Timing-based leak: measure response time for the same endpoint across guessed-true vs
   guessed-false parameter values (e.g., does a slow DB JOIN only execute when the queried
   resource actually exists and belongs to someone) — `performance.now()` around a `fetch()`/
   `<img>` load from the attacker page.

## Technique / Payload Library

**Frame-count leak (classic, cheap first test):**
```js
const win = window.open("https://target.com/dashboard", "_blank");
setTimeout(() => {
  console.log(win.length); // frame count differs auth vs unauth
  win.close();
}, 2000);
```

**Cross-origin redirect leak via Resource Timing:**
```js
const entries = performance.getEntriesByType("resource")
  .filter(e => e.name.includes("target.com"));
// redirectCount / transferSize differ across auth states
```

**postMessage wildcard-origin leak grep (JS recon, not runtime):**
```
grep -n "postMessage(" bundle.js | grep -v "'https://"
```

**ETag-length oracle (binary search a secret via result-count-dependent caching):**
```
1. Confirm the search/filter endpoint is cacheable and ETag varies with result count.
2. For a secret of unknown value (e.g. a victim's recovery-email domain), issue cross-origin
   prefetch/link requests for candidate substrings and compare ETag/Content-Length to narrow
   the search space character-by-character.
```

## Known False-Positive Patterns

- A frame-count/timing difference that ALSO differs run-to-run for the SAME account/state (noise,
  not a signal) — always take multiple samples per state before concluding there's a leak.
- A leak that only reveals information the victim's own browser already displays in the URL bar
  (e.g., leaking which page they're on when that's visible in browser history anyway) — no real
  cross-origin privacy boundary crossed.
- Login-state leaks on a target where the "authenticated" vs "unauthenticated" distinction isn't
  itself sensitive (public read-only app) — confirm the LEAKED FACT has actual privacy/security
  value before reporting.

## Evidence Requirements

- A PoC page (hosted or described) showing the measurable difference across two known states
  (logged-in victim vs logged-out, or member-of-org-X vs not), with the raw timing/frame-count/
  header values captured for both states side by side.
- Confirmation the leak is readable FROM A DIFFERENT ORIGIN than the target (the whole point of
  XS-Leaks) — same-origin "leaks" are not findings.

## Sources

- [Top 10 web hacking techniques of 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025) — accessed 2026-11-09, #8 cross-site ETag-length leak (originated as an unintended CTF solution).
- [Podcast: Top 10 Web Hacking Techniques of 2025](https://www.scworld.com/podcast-episode/3904-top-10-web-hacking-techniques-of-2025-and-a-hint-for-2026-james-kettle-asw-380) — accessed 2026-11-09, context on the 2025 list.

Cross-refs: `memory/targets/cache-poison.md` (shared caching-layer root cause with the ETag
variant), `memory/targets/cors.md` (adjacent cross-origin-leak class, but CORS leaks require a
misconfiguration — XS-Leaks work against correctly-configured CORS).
