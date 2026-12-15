# WordPress core-updater extracted-installer race: full pre-authentication-to-RCE PoC

- source: `hackerone-hacktivity`
- date: 2026-11-29

**source:** hackerone-hacktivity
**date:** 2026-11-29
**url:** https://hackerone.com/reports/3913508
**entry point:** `wp-admin/setup-config.php` inside the extracted core package under `wp-content/upgrade/<package>/wordpress/` during a core update
**precondition:** a full/complete core package update is in progress (full, no-content, new-bundled, localized full, or beta package); `wp-content/upgrade` is web-accessible with PHP execution; upgrade directory basename predictable via the package `Content-Disposition` filename
**trust boundary:** unauthenticated internet attacker vs the live site's `wp-config.php` and admin account
**bypass:** race the updater — request the extracted `setup-config.php` after extraction but before `copy_dir()` snapshots the tree. The setup script finds no config in its own temp tree, so it runs unauthenticated as if for a new install.
**proof method:** attacker writes a temp `wp-config.php` pointing at attacker-controlled MySQL; the updater copies it over the live `wp-config.php`; the site enters the first-install flow; attacker becomes first admin, uploads a PHP plugin, and reads `/flag`. End-to-end validated (disclosed HackerOne report #3913508).
**fp trap:** partial packages omit `setup-config.php`, so clean minor updates do not expose the installer; without the `Content-Disposition` header the 6-char random suffix (~62^6) is not guessable; a real update window is required
**chain opportunity:** config overwrite -> admin -> plugin upload -> RCE; same "installer exposed during update" pattern applies to other CMS/updater flows
**tags:** race-condition, hackerone-hacktivity

---
