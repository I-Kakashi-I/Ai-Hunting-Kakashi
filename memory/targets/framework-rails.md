# Ruby on Rails — tech-stack vuln knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Fingerprinting

**Strong indicators:**
- `/Gemfile` exposed, contains `gem 'rails'`
- `X-Request-Id` header with Rails-style request tracing
- Error page shows `ActionController::RoutingError` or a Rails stack trace
- `.ruby-version` or other `.rb`-adjacent artifacts exposed

**Weak/noisy alone:** generic `/admin`, generic `/api`.

**High-value prioritization signal:** Rails apps commonly follow a `/CONTENT_TYPE/RECORD_ID`
URL pattern where `RECORD_ID` is an auto-incrementing integer (e.g. `hackerone.com/reports/12345`
is itself a Rails app and follows this exact pattern). Sequential integer IDs are easy for
developers to overlook for per-object authorization — **prioritize IDOR testing on any Rails
target over other vuln classes**, specifically on every `/resource/:id`-shaped route. Cross-ref
`memory/targets/idor.md` for the full bypass-shape checklist to run once a candidate route is found.

## Testing Checklist

1. Fingerprint via `Gemfile` exposure and `/rails/info` routes.
2. Confirm via `.ruby-version` file.
3. Determine version via `Gemfile` (`gem 'rails', '~> 7.0.4'`) or `/rails/info/properties` if debug routes are reachable.
4. Check `/rails/info/routes` and `/rails/info/properties` — both should be disabled in production; if reachable, they dump the full route table and framework config.
5. Treat every sequential-integer-ID route as an IDOR candidate FIRST (see prioritization note above) before testing other vuln classes.
6. Check `/config/database.yml`, `/.env` for `SECRET_KEY_BASE`/DB credential exposure.
7. If `SECRET_KEY_BASE` leaks, treat as equivalent severity to Laravel's `APP_KEY` leak or Django's `SECRET_KEY` leak — session/cookie forgery, potential account takeover.

## Technique / Payload Library

- **High-value paths:** `/Gemfile` (reveals Rails version + gems), `/rails/info/routes` (full route disclosure — debug-only), `/.env` (may contain `SECRET_KEY_BASE`, DB creds), `/config/database.yml`.
- **Backup-file suffixes to always try on found config paths:** `database.yml.bak`, `Gemfile.bak`.
- **IDOR-first testing pattern** (see prioritization note): enumerate `/CONTENT_TYPE/:id` routes, swap to adjacent integers as a second authenticated account, check for ownership-boundary enforcement.
- **Wordlist:** `OneListForAll/dict/rails_short.txt`.

## Known CVEs (high-signal sample)

- **CVE-2016-0752** (Rails < 3.2.22.1 / 4.0.x / 4.1.x < 4.1.14.1 / 4.2.x) — directory traversal in Action View. CVSS 7.5.
- **CVE-2021-22881** (Action Pack Host Authorization middleware < 6.1.2.1 / 6.0.3.5) — open redirect. CVSS 6.1.
- **CVE-2021-22942** (Action Pack Host Authorization middleware, Action Pack >= 6.0.0) — open redirect (companion to CVE-2021-22881, check both). CVSS 6.1.

## Known False-Positive Patterns

- `Gemfile` 404 in production does NOT disprove Rails — many deployments correctly block it.
- Debug routes (`/rails/info/*`) disabled in production returning 404 is the expected/correct state, not evidence of a different framework.
- Generic admin/API paths are not Rails-specific signals on their own.

## Evidence Requirements

- Config disclosure: raw body showing actual `SECRET_KEY_BASE`/DB credential values, not a placeholder/template.
- IDOR: two-account cross-access proof per the standard `idor.md` evidence bar.
- Open redirect (Host Authorization CVEs): full redirect chain with the malicious `Host` header and the resulting `Location` response.

## Related Writeups

- No dedicated Rails writeup found in `writeups/processed/` as of 2026-11-09.

## Sources

- skills2: `enriched-security-skills/rails/SKILL.md`
- `cve-knowledge/references/CVE-2016-0752.md`, `CVE-2021-22881.md`, `CVE-2021-22942.md`
- `hackerone-knowledge/references/report-taxonomy.md`

Cross-refs: `memory/targets/idor.md`, `memory/targets/open-redirect.md`, `memory/targets/account-takeover.md`.
