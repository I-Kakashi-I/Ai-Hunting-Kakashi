# CMS / PHP-Framework Misconfiguration — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

Covers: WordPress, Joomla, Drupal, Magento/Adobe Commerce, generic PHP, Yii, Zend/Laminas.

## Attacker Model / Fingerprinting

- **WordPress**: `/wp-login.php` (login form w/ `wp-submit`), `/wp-admin/` redirect, `/wp-json/`
  returns `{"name":"...","description":...}`, header `X-Pingback: http://host/xmlrpc.php`,
  `readme.html` contains version, meta `generator: WordPress 6.x`, plugin paths under
  `/wp-content/plugins/<slug>/`.
- **Joomla**: `/administrator` login page w/ `Joomla!`, `/administrator/manifests/files/joomla.xml`
  version, `/language/en-GB/en-GB.xml`, `/components/com_*`.
- **Drupal**: `/CHANGELOG.txt` (version), `/core/lib/Drupal.php` `VERSION` constant, header
  `X-Drupal-Cache`/`X-Drupal-Dynamic-Cache`, `/?q=admin/views/ajax/autocomplete/user/a` JSON.
- **Magento**: `/admin` login, `/downloader/` (Magento 1 only), `/rest/V1/store/storeConfigs`
  JSON (often unauthenticated), `/graphql` customer queries, `/app/etc/local.xml` (DB creds if
  exposed), MagMI path `/magmi/web/js/magmi_utils.js`.
- **Generic PHP / Yii / Zend**: `X-Powered-By: PHP/x.y.z` header, `phpinfo.php`/`info.php`,
  Yii debug panel `/debug/default/view` (and `/frontend/web/debug/default/view` on the
  "advanced" template) with cookie `YII_CSRF_TOKEN`, Zend legacy `application.ini` or Laminas
  composer marker `zendframework/zendframework`.

## Testing Checklist

1. Version fingerprint first — version determines which CVE set even applies. WordPress:
   `readme.html` / generator meta / `load-styles.php?...&ver=`. Drupal: `CHANGELOG.txt`.
   Joomla: `joomla.xml`. Magento: `RELEASE_NOTES.txt` / `X-Magento-*` headers.
2. Probe backup/leftover files for every config path: `.bak`, `~`, `.old`, `.swp`, trailing
   dot/space/`...` tricks (`wp-config.php.`, `wp-config.php .`), and `.save`.
   - `wp-config.php` direct access 404s, but `wp-config.php.swp` or `wp-config.php.…` can
     return 200 — if the body looks binary/hex-encoded, hex-decode it (vim swap files are not
     plaintext dumps of the original but can still leak fragments).
   - Drupal: `sites/default/settings.php.bak`. Joomla: `configuration.php.bak`. Magento:
     `app/etc/local.xml.bak` / `local.xml~`.
3. Unauthenticated API/JSON surfaces: WordPress `/wp-json/wp/v2/users` (user enum via listing),
   `/?rest_route=/wp/v2/users`; XML-RPC `system.multicall` (brute-force amplification, pingback
   SSRF via `pingback.ping`); Magento `/rest/V1/store/storeConfigs` (store config leak),
   `/graphql` customer/downloadable-product queries without auth; Drupal `/jsonapi`, `/rest`.
4. Debug surfaces left on in prod: Yii `/debug/default/view` and template-prefixed variants
   (`/frontend/web/debug/default/view`, `/sapi/debug/default/view`) — leaks full request/response
   history, app config, sometimes DB creds, and historically chainable to RCE via debug toolbar
   actions; WordPress `WP_DEBUG_LOG` → `/wp-content/debug.log`; generic PHP `phpinfo.php`.
5. `admin-ajax.php` action enumeration (WordPress): many `wp_ajax_nopriv_*` actions are
   deliberately unauthenticated — enumerate `action=` values from plugin JS bundles and test each
   for state-changing side effects without auth.
6. AEM-style path-mangling bypass applies to several PHP CMS WAF rules too — if a direct path is
   blocked, try case variants, trailing slash/dot, double-encoding, and alternate casing on the
   whole path segment, not just the filename (e.g., Joomla `/Administrator`, phpMyAdmin
   `phpMyAdmin`/`PHPMYADMIN`/`phpmyAdmin` — many of these return 200 where the canonical casing
   is blocked by a case-sensitive WAF rule).
7. XML-RPC / SOAP SSRF: WordPress `pingback.ping` method accepts an attacker-controlled URL the
   server itself fetches — classic blind SSRF oracle, chain with `memory/targets/ssrf.md`.
8. Admin path renamed? Don't conclude "not WordPress/Joomla/Drupal" from a 404 on the canonical
   admin path — security plugins (WPS Hide Login) rename it; confirm via `/wp-json/` or other
   framework fingerprints before ruling it out.
9. GraphQL/REST on Magento: test both `/graphql` and `/rest/V1/*` for the same resource — one may
   enforce auth/ACL where the other doesn't (classic "front door defended, back door open"
   pattern, see `memory/targets/idor.md`).
10. Plugin/extension RCE surface: file-upload paths under `wp-content/plugins/<slug>/`,
    `components/com_media` (Joomla), extension managers — treat every third-party
    plugin/extension/theme as its own attack surface; check changelogs for recently patched CVEs
    the target's version predates.

## Technique / Payload Library

- **WordPress XML-RPC brute-force amplification**: `system.multicall` lets many login attempts
  ride in a single POST, bypassing simple per-request rate limits.
- **WordPress user enum without REST**: `GET /?author=1` → redirects to `/author/<username>/`,
  leaking the username in the `Location` header — do this once per site, not as a loop (counts
  as recon, not brute force).
- **AEM-style dispatcher bypass generalizes to CMS fuzzing** — insert a bare dot/segment before
  the extension: `/wp-conten/.json`, `/t.1.json`, `.tidy.infinity.json` style tricks are AEM-
  specific but the *principle* (insert empty path segment / alternate extension position to
  dodge a path-prefix WAF rule) transfers to any reverse-proxy-fronted CMS.
- **File extension RCE matrix for upload bypass** (cross-framework, from field notes):
  ASP stack → `.asa`, `.asax`, `.asp`, `.aspx`; Java → `.jsp`, `.jspx`; Perl → `.pl`; Python →
  `.py`; Ruby → `.rb`. Also restrict-worthy but often missed: `.bat`, `.cgi`, `.exe`, `.jar`,
  `.htm`/`.html`/`.svg`/`.swf`/`.cer`/`.hxt`/`.stm` (stored XSS, not RCE, if served inline).
- **phpMyAdmin casing bypass**: `phpmyadmin` → 301 (blocked/redirected), but
  `phpMyAdmin`/`PHPMYADMIN`/`phpMYadmin`/`phpmyAdmin` → 200. Try the full case-permutation set
  on any path a WAF/reverse-proxy rule appears to block.
- **SVN/`.svn` source disclosure** (generic PHP/legacy CMS deploys): `dirsearch -x 500,403` to
  find `/.svn/`, then `svn-extractor --url http://target --match database.php` to reconstruct
  source/config from the working-copy metadata, or hit `/.svn/wc.db` directly for a SQLite DB
  dump of the whole working-copy tree.
- **Magento local.xml / Drupal settings.php**: never directly exposed (PHP executes server-side)
  — only reachable via `.bak`/`~`/editor-swap variants, so always try those suffixes rather than
  the bare filename.

## Known CVEs (high-signal sample)

- CVE-2015-5622 — WordPress <4.2.3, XSS via `/kses.php` (authenticated).
- CVE-2018-6389 — WordPress ≤4.9.2, unauthenticated DoS via `load-scripts.php`/`script-loader.php`
  mass-script-enqueue resource exhaustion.
- CVE-2023-5561 — WordPress REST API user-field search leaks private-field values to
  unauthenticated users.
- CVE-2006-7109 — Drupal IMCE module <1.6, unrestricted file upload (authenticated).
- CVE-2018-7600 ("Drupalgeddon2") — Drupal <7.58 / 8.x <8.3.9/8.4.6/8.5.1, unauthenticated RCE —
  CVSS 9.8. If target is an unpatched legacy Drupal, this is the first thing to check.
- CVE-2014-9427, CVE-2014-9652, CVE-2015-2301 — assorted PHP core DoS/memory-safety bugs tied to
  specific PHP minor versions; relevant only when `X-Powered-By` discloses an old version.
- CVE-2017-12934 — PHP <7.0.21/7.1.7 heap use-after-free in `var_unserializer` — relevant to any
  Zend/Laminas or generic-PHP app on an old interpreter that `unserialize()`s attacker input.

## Known False-Positive Patterns

- Absence of a canonical fingerprint path (`/wp-login.php`, `/CHANGELOG.txt`, `/administrator`)
  does NOT disprove the CMS — security plugins/hardening routinely remove or rename these.
  Confirm via a second independent fingerprint (generator meta, REST/API root, cookie name)
  before concluding "not this CMS."
- `/wp-json/` 404 can mean `rest_authentication_errors` filter disabling REST, not absence of
  WordPress.
- 403 on a debug/admin path (Yii `/debug/default/view`, admin panels) indicates presence (IP
  allowlist or auth gate), not full exposure — note it as "present but gated," don't treat as a
  finding on its own.
- A 405/403 on `/xmlrpc.php` from a WAF (e.g., Wordfence) returning
  `XML-RPC server accepts POST requests only` is normal blocking behavior, not proof XML-RPC is
  disabled — try alternate methods/encodings per the bypass ladder before concluding it's closed.
- Generic paths (`/admin`, `/api`, `/login.php`, `/index.php`) are weak indicators on their own
  and collide across every PHP framework — never fingerprint a CMS from one generic path alone.

## Evidence Requirements

- Version-disclosure response (file/header/meta) + the specific CVE's affected-version range,
  side by side.
- For any backup-file leak: the raw response body (or a redacted excerpt proving DB
  creds/secrets are present), the exact URL including suffix tried, and confirmation the bare
  (non-suffixed) path 404s — proves the backup path is the actual leak vector.
- For XML-RPC/pingback SSRF or REST user-enum: baseline (no leak) vs attack (leak) request/
  response pair per AGENTS.md §8.

## Related Writeups

- `writeups/processed/authentication-bypass-onelogin-authentication-bypass-on-wordpress-sites-via-xmlr*.md`
  — OneLogin auth bypass on WordPress via XML-RPC chain (Uber).
- `writeups/processed/cross-site-request-forgery-csrf-wordpress-csrf-to-rce*.md` — WP CSRF
  escalated to RCE.
- `writeups/processed/remote-code-execution-magento-remote-code-execution-vulnerability*.md` and
  `remote-code-execution-rce-magento-rce-local-file-read-with-low-privilege-admin-r*.md` —
  Magento RCE / low-priv-admin local file read.
- `writeups/processed/remote-code-execution-rce-chaining-two-0-days-to-compromise-an-uber-wordpress*.md`
  — two chained 0-days against a WordPress install.
- `writeups/processed/remote-code-execution-rce-wordpress-design-flaw-leads-to-woocommerce-rce*.md`
  and `remote-code-execution-wordpress-some-bug-in-plupload.flash.swf-leading-to-rce-in*.md` —
  plugin-chain RCE patterns.
- `writeups/processed/sql-injection-multiple-vulnerabilities-in-a-wordpress-plugin-at-drive.uber.com*.md`
  and `sql-injection-sql-injection-in-wordpress-plugin-huge-it-video-gallery-in-uber*.md` —
  third-party plugin SQLi, reinforces "every plugin is its own attack surface."

## Sources

- `skills2/skills2/enriched-security-skills/{wordpress,joomla,drupal,magento,php,yii,zend}/SKILL.md`
- `skills2/skills2/tips from twitter_/tips_twitter.md` (wp-config swap-file leak, phpMyAdmin
  casing bypass, SVN extractor one-liners)
- `writeups/index.md` (keyword matches: wordpress, drupal, joomla, magento)
