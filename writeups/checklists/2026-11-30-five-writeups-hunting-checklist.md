# Hunting checklist — 2026-11-30 (from 5 new writeups)

Date: 2026-11-30
Source writeups (839 in index after daily update 2026-11-30, commit 1afa5e11):
- `race-condition-wordpress-core-updater-race-pre-auth-rce` — Critical — https://hackerone.com/reports/3913508
- `stored-xss-royco-critical-stored-xss-on-chain-fund-theft` — Critical — https://medium.com/@w0lf3ense/how-i-found-a-critical-stored-xss-on-royco-proved-on-chain-fund-theft-and-got-0-after-4-months-0369d03bdc64
- `auth-bypass-invite-oauth-redirect-account-takeover` — High — https://medium.com/@arshiashokoufezamir/the-invite-nobody-approved-turning-a-low-severity-bug-into-account-takeover-b8365d6b0fc8
- `authz-bypass-cloud-storage-sandbox-escape-private-files` — High — https://medium.com/@hikmatnoun14/how-i-escaped-a-cloud-storage-sandbox-and-accessed-private-files-e0104d405f47
- `saml-xsw-signature-wrapping-enterprise-sso-bypass` — High — https://medium.com/@t4nv1/how-a-saml-signature-wrapping-xsw-flaw-enabled-a-7-000-enterprise-sso-bypass-06a74cebe625

Scope rules (master-bugbounty-rules): in-scope targets only, safe proof only, skill gate before any test.

## 1. WordPress core-updater race → RCE (Critical, CVE-2026-119977, CVSS 8.1)
- During a core update, watch `wp-content/upgrade/` and whether `setup-config.php` becomes reachable without auth.
- Test: can you win the race and write a temporary `wp-config.php` pointing at a DB you control, so the updater copies it over the real config and the site enters first-install mode?
- Safe proof: first-install / first-admin state only on an in-scope test site — never overwrite a live config.

## 2. Royco Stored XSS via react-markdown (Critical)
- Find fields rendered with `react-markdown` (or similar) without a sanitizer — here, creating a market description without auth.
- Test: `<iframe srcdoc="<script>...">` in the description; confirm with `alert(document.domain)` only.
- Hunting angle: if it runs in the trusted domain, check what trusted-domain actions a victim could be tricked into (e.g. a MetaMask approval) — report the XSS, prove impact carefully, do not steal funds.

## 3. Invite + OAuth redirect → ATO (High)
- Two lows chaining: (a) invite auto-adds the victim to a project without acceptance; (b) login accepts any `redirect_url` without validation.
- Test: invite victim to your project, send a login link on the platform's own domain with `redirect_url` to your server, see if the victim's JWT leaks on login.
- Hunting angle: test every OAuth/login redirect parameter and every invite/accept flow for missing validation.

## 4. Cloud storage sandbox escape (High)
- An OAuth app restricted to its own folder: same token, same permissions — storage location in the header returned 400, the same request with it in the body returned 200 and listed 27 private files.
- Test: for every scoped-storage / file-list API, move the same parameter between header, query, body and path; compare 400 vs 200. Then check read / edit / public-share-link on files outside the sandbox (tested on 22 operations in the writeup).
- Hunting angle: parameter-location inconsistency is a cheap, high-yield API test.

## 5. SAML Signature Wrapping (XSW) → SSO bypass, $7,000 (High)
- SP verifies the signature on the signed element wherever it is in the XML, but reads identity from a different, unsigned node.
- Test: take one legitimate assertion, wrap it, inject a forged assertion with an admin identity you choose, and see if you get a full admin SSO session. Signature stays valid — the identity read is the flaw.
- Hunting angle: for any SAML SSO, map which node is verified vs which node is trusted for identity.

---
This checklist is not a writeup and is not counted in `writeups/index.md` (still 839). It is a test-steps companion to the 5 writeups above.
