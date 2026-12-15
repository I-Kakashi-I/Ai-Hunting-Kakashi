# Django / Flask (Python web) — tech-stack vuln knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Fingerprinting

**Django — strong indicators:**
- `/admin/` returns Django admin login page with literal string `Django administration`
- `/admin/login/?next=/admin/` (Django's default admin-login redirect pattern)
- `/app/settings.py` or `/django/settings.py` exposed (200 instead of 404)
- `X-Frame-Options: DENY` + a `csrftoken` cookie together
- Weak/noisy alone: generic `/admin/login`, `/static/`

**Flask — strong indicators:**
- `/.flaskenv` or `/.env` containing `FLASK_APP`
- `jinja2.exceptions.TemplateNotFound` or a Werkzeug debugger traceback on error
- `session` cookie containing `eyJ` (Flask's signed-but-not-encrypted session format — base64 JSON, trivially decodable, NOT a security boundary bypass by itself but confirms Flask)
- Weak/noisy alone: generic `/health`, `/login`

## Testing Checklist

1. Trigger a 404/500 to fingerprint: Django shows a debug traceback with `DJANGO_SETTINGS_MODULE` if `DEBUG=True`; Flask shows Werkzeug traceback if `FLASK_DEBUG=1`/`app.debug=True`.
2. Hit `/admin/` (Django) — check if renamed via `ADMIN_URL` setting; absence does not disprove Django.
3. Probe config/secret paths: `/app/settings.py`, `/settings.py`, `/settings.py.bak`, `/manage.py`, `/.env`, `/.flaskenv`, `/config.py`, `/instance/config.py`, `/application.cfg`.
4. Check for Werkzeug debug console: `/console`, `/_debug` — if the debug PIN is unset (`WERKZEUG_DEBUG_PIN=off` historically, or weak defaults), the debugger console itself is RCE.
5. Determine version: Django admin footer (`Django 4.2.1`), `django.VERSION` via settings leak; Flask rarely discloses version unless debug is on (check Werkzeug traceback banner).
6. Test SSTI if any user input reaches a Jinja2 template directly (Flask `render_template_string`, Django's `{% %}` is safer by default but custom template loaders / `Template(request_input)` patterns exist) — see `ssti.md` for the Jinja2 payload ladder.
7. DRF (Django REST Framework) APIs: test array-parameter IDOR — parent-object authorization checked, but per-object/array-element authorization skipped (`synonym_tag_ids` class of bug — see `idor.md`).
8. If AngularJS is used client-side anywhere in a Python-backed app, test `{{7*7}}` in any field that might render client-side — if `49` appears, that's AngularJS client-side template injection (CSTI), independent of the Python backend.

## Technique / Payload Library

- **Django debug-mode RCE**: `DEBUG=True` in production + exposed werkzeug-style traceback can leak `SECRET_KEY`, DB credentials, and installed apps. Documented acquisition case: Django debug mode → RCE in a Microsoft acquisition (see Sources).
- **Django health/debug endpoint leaks**: `/app/tmp/healthcheck.json`, `/fxa-rp-events` — app-specific debug panel exposure pattern (seen in a real H1 report, see Sources).
- **Django fuzz path list**: `/bet_api`, `/healthcheck`, `/oidc`, `/rest-api/`, `/api-soap/`, `/api/v1/ums/`, `/api/v1/dms/`, `/api/v1/transaction/`, `/api/v1/log/`, `/api/v1/reports/`, `/api/v1/organization/`, `/api/v1/legal_entity/`, `/api/v1/tpdr/`, `/api/v1/integral_docs/`, `/api/v1/countries`.
- **Flask Werkzeug debug console RCE**: if `/console` or a traceback page offers a Python shell and the debug PIN is bypassable/unset, this is direct RCE (`os.system`, `subprocess` in the inline Python prompt).
- **Flask SECRET_KEY disclosure → session forgery**: `.env`/`config.py`/`.flaskenv` leak → forge Flask session cookie (same risk class as Laravel `APP_KEY` / Rails `SECRET_KEY_BASE`, see `framework-laravel.md` / `framework-rails.md`).
- **Backup-file disclosure**: `settings.py.bak`, `settings.py~`, `config.py.bak` — always try `~`, `.bak`, `.orig`, `.swp` suffixes on every found config path (cf. the `wp-config.php.swp` tip in the general tips corpus).
- **Wordlists**: `OneListForAll/dict/django_long.txt`, `django_short.txt`, `flask_short.txt`, `flask_long.txt` for fuzzing.

## Known CVEs (high-signal sample)

- **CVE-2019-14232** (Django < 1.11.23 / 2.1.11 / 2.2.4) — DoS in `django.utils.text`/trans handling. CVSS 7.5.
- **CVE-2021-3281** (Django < 2.2.18 / 3.0.12 / 3.1.6) — Path traversal in `django.utils.archive.extract` (used by `startapp`/`startproject` template extraction). CVSS 5.3.
- **CVE-2023-43665** (Django < 3.2.22 / 4.1.12 / 4.2.6) — DoS via `django.utils.text.Truncator` `chars()`/`words()` with `html=True` — catastrophic backtracking regex. CVSS 7.5.
- Flask: no direct CVE in the local corpus; version-specific issues are typically in Werkzeug (debug console) rather than Flask itself — check Werkzeug CVEs separately when fingerprinted.

## Known False-Positive Patterns

- `/admin` 404 does not disprove Django — `ADMIN_URL` is frequently customized/renamed.
- `/app/settings.py` returning 403 (not 404) still indicates Django + a misconfigured-but-blocking web server rule — worth retrying with extension tricks (`settings.py/`, `settings.py%00`, double-encoding) rather than writing it off as hardened.
- Generic `/admin` path collisions with WordPress/Laravel/other admin panels — confirm with Django-specific markers (`Django administration` string, `csrftoken` cookie) before concluding Django.
- Flask `/health/` with vs without trailing slash may just be a 301 redirect, not a real distinct endpoint — check `Location` header before treating as two surfaces.
- `jinja2.exceptions.TemplateNotFound` on a generic 404 is informational only, not SSTI — SSTI requires user input to reach the *content* of a template, not just trigger a template-lookup error.

## Evidence Requirements

- Raw request/response proving the specific config/debug file returned 200 with real content (not a custom 404 page that happens to return 200).
- For debug-console RCE: request/response showing command execution output or an OOB callback — not just "console reachable."
- For DRF array-IDOR: two-account diff showing the array-element object belongs to a different user than the authenticated session.

## Related Writeups

- No dedicated Django/Flask writeup found in `writeups/processed/` as of 2026-11-09. The closest adjacent entries (`authentication-bypass-authentication-bypass-in-nodejs-application.md`, `remote-code-execution-paypal-node.js-code-injection-rce.md`) are index stubs with title/tags only, no extracted body — see `framework-nodejs.md` Related Writeups for the same caveat.

## Sources

- skills2: `Hacking Django/Django.md`, `Hacking Django/exposing-django.yaml`, `enriched-security-skills/django/SKILL.md`, `enriched-security-skills/flask/SKILL.md`
- `cve-knowledge/references/CVE-2019-14232.md`, `CVE-2021-3281.md`, `CVE-2023-43665.md`
- `hackerone-knowledge/references/report-taxonomy.md`
