# Exceptional-Condition / Verbose-Error Abuse — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.
>
> Sources: skills2 `hunt-exceptional-conditions/SKILL.md`, `web2-vuln-classes/SKILL.md` §21
> (Error Disclosure / Debug Endpoints). Maps to OWASP A10:2025 "Mishandling of Exceptional
> Conditions". No dedicated writeups category exists in the corpus for this class yet — see
> Related Writeups below for the closest adjacent entries (information-disclosure-tagged items
> under other primary categories).

## Attacker Model

A well-built app catches exceptions and returns a clean, generic error. A broken one, handed
input it didn't anticipate, throws an unhandled exception and renders a **developer error page**
straight to the client — leaking stack traces, ORM/query internals, server file paths, and
framework/library versions. The disclosure itself is the finding, and it arms a second-stage
attack (SQLi confirmation, LFI path, forged session via a leaked signing key).

## Testing Checklist

- [ ] Every input-accepting endpoint is a candidate; prioritize JSON APIs with typed fields,
      numeric/id path or query params, search/filter/sort params, and upload endpoints.
- [ ] Take a known-good baseline request and break ONE assumption at a time (don't combine
      mutations — you lose the ability to tell which one triggered the leak):
  - Wrong type: a numeric/string field sent as an array or object.
  - Malformed body: truncated/invalid JSON, unterminated string, stray brace, wrong/missing
    `Content-Type`.
  - Boundary/oversized: very long string, huge/negative/overflow number.
  - Null byte / control characters embedded in a value.
  - Unicode normalization mismatch between a sanitizer and the DB layer.
- [ ] Watch the RESPONSE BODY on every status code, not just 500s — a 200 or 400 can still carry
      a stack trace or framework error page in the body.
- [ ] Probe known debug/admin surfaces directly (don't re-probe ones already in
      `wordlists/sensitive-files.txt` — this list is for surfaces *not yet* covered there):
      Symfony `/_profiler/` (request+token replay) and `/_profiler/phpinfo`; Django
      `/__debug__/` (django-debug-toolbar panels: SQL, settings); Next.js `/_next/data/`
      (SSR payload leak) and `/_next/static/chunks/` (hardcoded secrets in JS); Go
      `/debug/vars` (expvar) and `/debug/pprof/` (goroutine stacks); Spring Boot
      `/actuator/heapdump` (full JVM heap, grep for secrets), `/actuator/mappings` (hidden
      internal routes), `/actuator/loggers` (bump log level to leak more); GraphQL `?debug=1`.

## Technique / Payload Library

**Triggering malformed-input errors:**
```
POST /api/Feedbacks   {"rating":"notanumber","comment":[1,2,3]}
/api/user/abc                        -> ORM error with column names (numeric ID -> string)
/api/user/-1                         -> unhandled signed overflow
/api/user/9999999999999999999        -> int overflow / type cast error
{"user": null}                       -> NullPointerException
{"user": []}                         -> ClassCastException
{"user":                             -> truncated JSON, parser stack trace
/api/user/1%00.json                  -> path-normalisation difference via null byte
?page=99999999                       -> OOM or query-timeout trace
POST JSON as Content-Type: text/xml  -> XML parser dump
Content-Type: multipart/form-data;   (empty boundary) -> Busboy/Undici stack trace
/api/user/admin<zero-width-char>     -> diff path between sanitiser and DB
```

**Stack-trace signature regex per framework** (grep every 4xx/5xx body for these):
```
Django        Traceback \(most recent call last\)             -> check DEBUG=True -> DB creds, SECRET_KEY -> forge sessions
Spring/Java    at \S+\(.*\.java:\d+\)|NestedServletException   -> check /actuator/* -> /env -> secrets / JWT key
Symfony (PHP)  Whoops\\Run|\\Symfony\\.*\\Exception             -> check /_profiler/ -> request tokens -> replay/auth bypass
Rails          /app/controllers/|/gems/.*\.rb:\d+:in            -> check dev mode -> web-console RCE
ASP.NET (YSOD) \[\w+Exception:|Server Error in '.+' Application -> check trace.axd, elmah.axd -> request replay
PHP            (Warning|Fatal error|Notice):.*on line \d+       -> path disclosure -> LFI / config leak
Node.js        Error: .*\n\s+at \S+ \(.*:\d+:\d+\)              -> look for /__debug__/, source maps
Go             goroutine \d+ \[running\]:|runtime/panic\.go     -> expvar at /debug/vars, /debug/pprof
```

**Chains that pay** (the leak alone is usually Low; the chain is what gets severity):
```
Stack trace -> framework version -> public CVE -> RCE               High-Critical
/actuator/env -> spring.datasource.password -> DB access             Critical
/actuator/env -> JWT signing key -> forge admin token                 Critical (ATO)
/actuator/heapdump -> grep secrets -> AWS access keys                 Critical
/_profiler/ -> capture victim session token -> account takeover       Critical
/_next/data/ -> SSR-rendered API responses -> IDOR without auth       High
DEBUG=True (Django) -> SECRET_KEY leak -> session forgery              Critical
PHP path disclosure -> LFI parameter discovered earlier -> RCE         Critical
Stack trace alone, no further pivot possible                           Low -> likely N/A
```

## Known False-Positive Patterns

- A clean JSON error (`{"error":"Invalid input"}`) with no internals is correct handling, not a
  finding.
- "Yellow page" / generic "Internal Server Error" with zero framework/path/internals signal = N/A,
  no evidence of a leak.
- "It returned 500" alone, without capturing the actual leaked artifact (path string, ORM class
  name, version number, specific stack frame), is not disclosure — you must show the artifact.
- A leaked internal path/hostname with no secret and no public CVE match for the disclosed
  version is Low/Informational at best — don't inflate a bare path disclosure to High without a
  demonstrated next step.

## Evidence Requirements

- The exact leaked artifact (full stack frame, file path, ORM class name, library/framework
  version string) captured in the raw response body — not a paraphrase.
- The specific input mutation that triggered it (one variable changed from the baseline request),
  so the finding is reproducible from a clean baseline + single diff.
- If claiming a chain (e.g. version → CVE → RCE), the CVE ID and a demonstrated PoC step, not just
  "this version is known vulnerable" as an assertion.

## Related Writeups

No writeups are tagged specifically for this class yet in the corpus. When a stack-trace/debug
disclosure is found during a hunt, check whether it chains into a class that DOES have corpus
coverage — `memory/targets/sqli.md` (disclosed SQL error), `memory/targets/lfi.md` (disclosed
absolute path), `memory/targets/jwt.md` (disclosed signing key) — and cite those writeups in the
chained report instead.

## Trending additions -- 2026-11-09 -- web research

Confirmed: "Mishandling of Exceptional Conditions" is now an OFFICIAL top-level OWASP Top 10 2025
category (A10:2025) rather than a minor sub-issue — multiple independent 2025/2026 analyses of the
new OWASP Top 10 release confirm this as one of exactly two newly-added categories (the other being
Software Supply Chain Failures). This raises the baseline severity expectation for this class in
any OWASP-Top-10-aligned program scope/reward table — treat findings here as squarely in-scope,
not a borderline/informational edge case.

## Sources

- skills2: `hunt-exceptional-conditions/SKILL.md`, `web2-vuln-classes/SKILL.md` §21.
- Cross-refs: `memory/targets/sqli.md`, `memory/targets/lfi.md`, `memory/targets/jwt.md`,
  `memory/targets/account-takeover.md` (actuator/env → JWT key → forge admin token chain).
- Trending section (web, accessed 2026-11-09): [OWASP Top 10: Broken access control still tops app security list](https://www.theregister.com/2025/11/11/new_owasp_top_ten_broken/) — confirms A10:2025 new category.
