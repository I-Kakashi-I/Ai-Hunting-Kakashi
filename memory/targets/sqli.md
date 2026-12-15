# SQL Injection (SQLi) — per-class checklist

> Companion to `skills/sqli.md` and the registry. Filled from confirmed findings
> and FPs; keep it current.

## Checklist

1. Find parameters hitting DB-backed features: search, filters, sort, ids, login.
2. Test with a benign marker and single-quote probe; watch for error deltas.
3. Classify: boolean-based, error-based, UNION, time-based, blind.
4. Confirm extraction or boolean oracle with two distinct conditions.
5. Note DB type from error signatures or version functions.
6. Check secondary injections: order-by, group-by, JSON query params.

## Confirmed payloads / observations

_(none yet)_

## False-positive patterns

_(none yet — see memory/FALSE_POSITIVE_DB.md)_

## Evidence requirements

- Baseline request/response pair vs injected pair (same endpoint).
- For blind: timing deltas or boolean oracle outputs, two runs.
- For UNION: the extracted data itself (no full dump; a single row suffices).

## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/sqli.md: (a) Engine-fingerprint cheat: `||'` works -> Oracle/Postgres/DB2/Informix; `rownum`/`dual` confirms Oracle; `@@version` MySQL/MSSQL; `pg_sleep` Postgres; BigQuery error text 'INVALID_ARGUMENT: Syntax error'. (b) FP traps: (i) LIKE `_`/`%` as single-char wildcards -- always escape in bruteforce charset; (ii) intermittent WAF returning same body as app FALSE -- single-shot oracle unreliable, must retry; (iii) double-decoded input -- payload must survive outer decode. (c) Second-order pivot checklist: filename, UA, Referer, email registration name, profile fields, uploaded archive metadata, imported CSV cells -- store first, trigger on list/report page. (d) Always probe JSON string values with `"a\"<payload>#"` not just `'`. (e) When UNION blocked by ORDER BY or by keyword filter, switch to boolean oracle via subquery row-count or division-by-zero rather than hunting UNION bypasses.

## Checklist additions from writeups corpus -- 2026-11-05

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/sqli.md: (a) Engine-fingerprint cheat: `||'` works -> Oracle/Postgres/DB2/Informix; `rownum`/`dual` confirms Oracle; `@@version` MySQL/MSSQL; `pg_sleep` Postgres; BigQuery error text 'INVALID_ARGUMENT: Syntax error'. (b) FP traps: (i) LIKE `_`/`%` as single-char wildcards -- always escape in bruteforce charset; (ii) intermittent WAF returning same body as app FALSE -- single-shot oracle unreliable, must retry; (iii) double-decoded input -- payload must survive outer decode. (c) Second-order pivot checklist: filename, UA, Referer, email registration name, profile fields, uploaded archive metadata, imported CSV cells -- store first, trigger on list/report page. (d) Always probe JSON string values with `"a\"<payload>#"` not just `'`. (e) When UNION blocked by ORDER BY or by keyword filter, switch to boolean oracle via subquery row-count or division-by-zero rather than hunting UNION bypasses.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- devanshbatham-awesome-bugbounty-writeups

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham-awesome-bugbounty-writeups)

Add to memory/targets/sqli.md: (a) Engine-fingerprint cheat: `||'` works -> Oracle/Postgres/DB2/Informix; `rownum`/`dual` confirms Oracle; `@@version` MySQL/MSSQL; `pg_sleep` Postgres; BigQuery error text 'INVALID_ARGUMENT: Syntax error'. (b) FP traps: (i) LIKE `_`/`%` as single-char wildcards -- always escape in bruteforce charset; (ii) intermittent WAF returning same body as app FALSE -- single-shot oracle unreliable, must retry; (iii) double-decoded input -- payload must survive outer decode. (c) Second-order pivot checklist: filename, UA, Referer, email registration name, profile fields, uploaded archive metadata, imported CSV cells -- store first, trigger on list/report page. (d) Always probe JSON string values with `"a\"<payload>#"` not just `'`. (e) When UNION blocked by ORDER BY or by keyword filter, switch to boolean oracle via subquery row-count or division-by-zero rather than hunting UNION bypasses.

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Sources: skills2/hunt-sqli/SKILL.md (29 disclosed reports, incl. modern NoSQL/ORM-bypass CVEs), writeups corpus (ngalongc/devanshbatham reference sets).

**Technique priority — pick by whether the endpoint reflects data, not by what the page's own hints suggest.** A search/listing/report page that shows rows back → go straight to **UNION** extraction (fast, provable in the response). Reserve blind boolean/time-based char-by-char extraction for endpoints that reflect nothing — it is the slow last resort, not the default. Distrust in-app tutorial text steering you toward the harder path.

**UNION column-count discipline:** establish the column count FIRST via `ORDER BY 1--`, `ORDER BY 2--`, ... (increment until it errors → count = last good), or `UNION SELECT NULL--` adding one NULL at a time up to ~12. A UNION with the wrong column count silently returns no rows — indistinguishable from "not vulnerable." Most failed SQLi attempts are just a wrong column count, not a dead injection.

**Crown-jewel targets (highest hit-rate):** regional/legacy subdomains (`.cn`/`.co` variants, email-tracking subdomains like `sctrack.email.*`) — lower security maturity, outside the main WAF perimeter; third-party plugins on enterprise domains (WordPress plugin `album_id`/`id` params — the brand pays even though the vuln is a $20 plugin); internal tools exposed externally (Apache Airflow, GitHub Enterprise admin UI) — "authenticated-only" often means an over-privileged DB connection, not safety; search/filter/sort/report params generally.

**Modern/CVE-grounded patterns to probe for specifically:**
- NoSQL via Mongoose `populate({match:{$where:...}})` — JSON body forwarded into an ORM's `match` filter can still reach raw `$where` even when the top-level query is "safe" (CVE-2024-53900/CVE-2025-23061 class). Test any `populate`/`include`/`expand`-style nested-filter param with `{"$where":"sleep(5000)||true"}`.
- ORM raw-fragment SQLi via JSONField/column-alias injection — Django `.values('data__")...')`-class bugs: a JSON-path key used unescaped as a SQL column alias (CVE-2024-42005). Probe any endpoint that lets you name a JSON key/field to sort/select by.
- Second-order SOQL/boolean-blind on invite/redeem-code endpoints — differentiate "invalid code" vs "valid code, different redirect" responses; that boolean gap is the oracle (Mozilla `mozilla.social` invite-endpoint pattern).
- GraphQL resolvers: the same engine-specific time-based payloads apply inside resolver args — don't skip GraphQL just because the transport is POST JSON.

**WAF/filter bypass ladder (apply one variable at a time, per AGENTS.md §6):** keyword obfuscation (`SELECT/**/username`, case toggling `SeLeCt`, MySQL version-comment `/*!50000SELECT*/`); encoding (`%27`, double-encode `%2527`, Unicode lookalike quote `ʼ`); operator substitution (`||` instead of `OR`, `&&` instead of `AND`, `UNION ALL SELECT` instead of `UNION SELECT`); function substitution when `SLEEP`/`UNION` is blocked (`BENCHMARK(10000000,MD5(1))`, `GET_LOCK('a',5)`, `INTO OUTFILE`); header-based injection to dodge URL-only WAFs (`X-Forwarded-For`, `User-Agent`, `Referer`); chunked transfer-encoding to split the payload across the WAF's reassembly boundary.

**Raw one-liner tips worth keeping on file:**
- Time-based blind found on a `sitemap.xml?offset=` param: `offset=1;SELECT IF((8303>8302),SLEEP(9),2356)#` — reminder that sitemap/robots/static-looking endpoints can still be dynamically generated and injectable; sqlmap: `sqlmap -u "target/sitemap.xml?offset=1" -p offset --level 5 --risk 3 --dbms=MySQL --test-filter="MySQL >= 5.0.12 stacked queries"`.
- SQLi via the **parameter NAME**, not just its value: `someparam[id) VALUES (NULL); WAITFOR DELAY '0:0:5';--]=test` — when an app builds an INSERT from a bracketed param key (PHP array-param style), the key itself is unparameterized.
- Classic login-form boolean bypass still worth a shot first: username/password = `'--` or `"--`.

**Escalation chains (don't stop at data read):**
- SQLi against a DB user with `FILE`/`xp_cmdshell`/`COPY ... FROM PROGRAM` privileges is an RCE primitive, not just a read: MSSQL union SQLi → `EXEC xp_cmdshell 'whoami'`; Postgres with `pg_read_server_files` or `COPY ... FROM PROGRAM 'id'`; MySQL `FILE` priv → `INTO OUTFILE` webshell drop to web-root.
- Blind SQLi that extracts `users.uuid`/id columns feeds directly into IDOR enumeration at scale — treat a confirmed read-primitive as a UUID generator for the next surface, not just a standalone finding.
- SQLi on `password_reset_tokens` (read or insert a row for a target email) → ATO without ever touching the original password.

**FP / rigor traps (do not skip):** a 200ms delta on a `SLEEP(10)` payload is noise, not confirmed blind SQLi — require 5 trials at baseline vs 5 trials at the delay with non-overlapping timing, or an OOB DNS/HTTP callback with a unique per-test marker. An error-message change alone, with no data extracted and no timing proof, is informational at best — Gate-0 requires one of: extracted DB version/name, proven timing control, a row from `information_schema.tables`, an auth bypass via boolean injection, or (NoSQL) a login bypass/collection dump.

**Real-world examples (writeups corpus):** GitHub Enterprise SQL injection; SQLi in WordPress plugin "Huge IT Video Gallery" on an Uber-owned domain (third-party-plugin-on-enterprise-brand pattern); SQLi on `sctrack.email.uber.com.cn` (regional/legacy-subdomain pattern); Yahoo root-access SQLi and a separate Yahoo SQLi→RCE→root-privilege chain; "Bypassing Host Header to SQL injection to dumping Database" (host-header-as-injection-vector); Mongo/NoSQL injection write-ups in `writeups/processed/miscellaneous-nosql-injection.md` and `miscellaneous-study-this-if-you-like-to-learn-mongo-sql-injection.md`.

**Reference wordlist:** `D:\Dev\HUNTING\skills2\skills2\Sql injection\sqlpayload.txt` — large (1489-line) generic SQLi payload list (error/boolean/time-based across MySQL/MSSQL/Postgres/Oracle/SQLite, column-count brute sets, LDAP/XPath stray entries). Use as a fuzz-list source for automated sweeps, not for manual triage — the hand-picked payloads above cover the same ground with context.

## Trending technique additions -- 2026-11-09 -- web research

> New additions to the WAF/filter bypass ladder already documented above — add these BEFORE falling
> back to blind/time-based extraction, since they're often enough to restore UNION/error-based speed.

- **JSON-wrapped payloads:** several major WAF rule sets have historically not parsed SQL syntax
  embedded inside a JSON string value the same way they parse it in a raw query-string/form param —
  wrap the injection in a JSON body (`{"search":"' UNION SELECT ..."}`) and send with
  `Content-Type: application/json` even if the endpoint also accepts form-encoded, since the WAF's
  SQLi ruleset may only be wired to inspect non-JSON bodies. Always compare WAF response between the
  two content-types for the identical payload.
- **HTTP parameter pollution to desync WAF vs. app:** send the same parameter twice with different
  values (`id=1&id=' OR 1=1--`) — some WAFs inspect only the first occurrence while the app (depending
  on framework) uses the last, or vice versa. One 2025 vendor study (unverified, treat as directional
  not exact) reported parameter pollution bypassing WAF SQLi rules at a much higher rate than plain
  injection — worth trying early in the bypass ladder, not as a last resort.
- **Named mutation strategies from academic WAF-evasion research (BWAFSQLi, 2026):** "Quotation Mark
  Encoding" (encode the quote character itself in a way the WAF's regex doesn't recognize but the DB
  driver still decodes) and "Comment Extension" (pad/extend inline comments `/*!...*/` or `/**/` beyond
  what the WAF's comment-stripping regex expects) — both are adversarial mutations specifically designed
  to survive WAF normalization while still parsing correctly at the DB layer. Try as a next step after
  the keyword-obfuscation/encoding ladder already documented fails.
- **Second-order injection as a WAF bypass, not just a persistence trick:** storing a clean-looking
  payload (passes WAF on write) that only becomes dangerous when read back into a second query (profile
  name re-used in a report-generation query, for example) bypasses the WAF entirely on the exploit leg,
  since the WAF never sees the second query's construction — only the harmless-looking write request.

Sources: [Bypassing WAFs in 2025: New Techniques and Evasion Tactics](https://medium.com/@gasmask/bypassing-wafs-in-2025-new-techniques-and-evasion-tactics-fdb3508e6b46), [BWAFSQLi: Bypassing Web Application Firewall with Adversarial SQL Injections](https://dl.acm.org/doi/pdf/10.1145/3788286), [SQL Injection 2026: Blind, Time-Based, ORM Bypass, and WAF Evasion](https://hivesecurity.gitlab.io/blog/sql-injection-complete-guide-2026/) — accessed 2026-11-09. BWAFSQLi's publication date/venue could not be independently confirmed; treat the two named strategies as directional technique names, not a verified exploit recipe.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: hackcommander.github.io "Human 1 - sqlmap 0: defeating automation through
> manual exploitation" (clean fetch).

- **When sqlmap/a scanner detects-but-can't-extract, don't accept "it's blocked" —
  manually decompose the payload into its smallest syntactic pieces** (operators, quotes,
  function names) and test each piece in isolation to find exactly which tokens a WAF
  strips vs. passes, then rebuild a working payload from only the surviving pieces.
- **Fixed timing oracle when response body never changes:** conditional `SLEEP()` via
  `IF(cond, SLEEP(n), null)` is a universal fallback oracle for blind injection when there's
  no visible content/length diff to read.
- **Swap blocked primitives for semantically-equivalent syntax** rather than giving up:
  `=` blocked → use `LIKE`; quoted string literals blocked → build via `CHAR(n)` ASCII
  codes; `SUBSTR(x,i,1)` blocked → use the equivalent `RIGHT(LEFT(x,i),1)`; `DATABASE()`
  blocked → try the MySQL synonym `SCHEMA()`. Verify the equivalence in a sandbox/online
  interpreter first, before spending live requests proving it.
- **Narrow the brute-force keyspace with domain knowledge** — MySQL identifiers are
  restricted to `[a-zA-Z0-9_$]`, so sweep that reduced charset instead of the full ASCII
  range (faster, less noisy against a WAF).
- **Measure length before dumping content** (`LENGTH(x) LIKE n`) to size the brute-force
  and sanity-check the oracle is still reliable before the expensive per-character sweep.
- **Company-specific phrase dorking for asset discovery:** a distinctive internal phrase
  (report title, footer line, branding string) can surface sibling hosts/bare-IP assets
  with no clean subdomain-enumeration trail — a useful recon pivot beyond standard
  subdomain tools.
- **Maximize proof of impact before reporting** — stopping at "recovered DB name" instead
  of escalating to row data / file read-write / RCE likely under-values the finding;
  push further before writing the report.
