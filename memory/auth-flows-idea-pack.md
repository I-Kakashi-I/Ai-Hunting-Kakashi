# AUTH-FLOW IDEA PACK — login / register / forgot-password / MFA / session

> Assembled 2026-11-25 from: idea_rules.json (auth surfaces), memory/targets
> checklists (6 files), 51 auth writeups (index), skills2 (20 resources incl.
> hunting-ideas IMPROPER_AUTHENTICATION bank), session skills (hunt-ato,
> hunt-mfa-bypass, hunt-forgot-password, hunt-auth-bypass, hunt-brute-force,
> hunt-session, hunt-captcha-bypass, authentication-security, credential-attack).
> Use: on any target with login/register/reset surfaces, these ideas
> auto-generate via idea_matrix; this pack is the deep-dive manual + resource map.

## Flow 1 — LOGIN

| Idea | Detail | Source |
|------|--------|--------|
| Rate-limit classification FIRST | burst ~50 requests, log status+latency; detect shadow-throttle by seeding a KNOWN-GOOD cred (your own account) | credential-attacks.md |
| Username/email enumeration | string diff + status diff + timing diff (median of 30+ samples) | credential-attacks.md |
| IP-rotation throttle bypass | X-Forwarded-For / X-Real-IP / X-Originating-IP rotation | credential-attacks.md |
| CAPTCHA omission | remove CAPTCHA field from POST entirely — fastest common finding | credential-attacks.md, hunt-captcha-bypass |
| Sliding-window counter bypass | game "N requests per window" CAPTCHA logic | credential-attacks.md |
| Session fixation | pre-auth cookie → authenticate → is it still the same session? | session-management.md |
| JWT as login credential | alg:none, RS256→HS256 confusion, missing exp/jti | account-takeover.md, hunt-jwt-crypto |
| Magic-link identifier abuse | passwordless-signup / magic-login sets account by identifier — supply VICTIM identifier | account-takeover.md |
| Default credentials | only with explicit approval; Shodan dorks | credential-attacks.md |
| ReDoS on login validation fields | catastrophic backtracking patterns | credential-attacks.md |

## Flow 2 — REGISTER

| Idea | Detail | Source |
|------|--------|--------|
| Duplicate-registration overwrite | register a@x.com/passA → register again a@x.com/passB → succeeds? login with passB and check passA invalidated | registration-flow-abuse.md |
| Email-case/unicode normalization | Abc@x.com vs abc@x.com — same account? separate? | registration-flow-abuse.md |
| Pre-account takeover | victim's account exists pending/unverified — register with victim email before they confirm | account-takeover.md, hunt-ato |
| Mass unrate-limited registration | burst /signup rotating emails (only where program allows) | credential-attacks.md |
| Response-diff enumeration | register existing email vs new — response diff reveals accounts | auth-bypass.md |
| Mass assignment on register | add role/admin/verified fields to the signup POST | hunt-api-misconfig |

## Flow 3 — FORGOT PASSWORD

| Idea | Detail | Source |
|------|--------|--------|
| Host-header reset poisoning | swap Host / X-Forwarded-Host / X-Host / X-Forwarded-Server in reset request → link goes to attacker | account-takeover.md, hunt-host-header |
| Reset token leak via Referer | token in URL + page loads any cross-origin resource | account-takeover.md |
| Predictable/weak reset tokens | 6-digit numeric, timestamp-derived, sequential → brute | account-takeover.md |
| No-expiry / reuse / cross-account token | request → use → reuse; request for A, reset B | account-takeover.md |
| Token exposed in response body | forgot-password API returns token directly (not just email) | credential-attacks.md, hunt-forgot-password |
| Email change without re-auth | PUT /api/user/email with no current-password/OTP → attacker sets email first | account-takeover.md |
| Password change without step-up + login oracle | change-password accepts no current password; pair with login-response oracle | account-takeover.md |
| Rate-limit on forgot-password | enumeration via response/timing diffs | hunt-forgot-password |

## Flow 4 — MFA / 2FA

| Idea | Detail | Source |
|------|--------|--------|
| Skip the step | valid creds → pre-MFA session → directly navigate to post-MFA URL | mfa-bypass.md, hunt-mfa-bypass |
| OTP replay | complete flow once, log out, resubmit SAME OTP | mfa-bypass.md |
| Null/blank/000000 code | missing field treated as "skip check" | mfa-bypass.md |
| OTP brute + factor brute | brute the 6-digit space; check backup-code brute + reuse | mfa-bypass.md, 2fa-cracked writeups |
| Referer/status spoof | blocked direct nav → set Referer to MFA page URL | mfa-bypass.md |
| Clickjack the 2FA-disable button | iframe the disable-2FA settings page | mfa-bypass.md, hunt-clickjacking |
| 2FA persistence after password recovery | recover password → 2FA state survives? attacker-controlled factor? | writeup: 2fa-persistence-after-password-recov |
| Backup-factor downgrade | SMS factor with no rate limit as the weak leg | hunt-mfa-bypass |

## Flow 5 — SESSION

| Idea | Detail | Source |
|------|--------|--------|
| No invalidation on logout | capture session → logout → replay OLD cookie | session-management.md |
| No invalidation on password/email change | **persistent-ATO core** — same account two sessions, change password, old session live? | session-management.md |
| Session-ID entropy | collect 200+ IDs, Shannon entropy / PRNG prediction | session-management.md, rejetto Z3 lesson |
| JWT-as-session missing exp/jti | decode header+payload | session-management.md |
| Refresh-token rotation & reuse | rotate RT1→RT2, replay RT1 — accepted? | session-management.md |
| OAuth/SSO session linkage | logout at IdP only, replay app session cookie | session-management.md |
| Session puzzling | same session var reused for multiple purposes | session-management.md |
| DBSC downgrade | Sec-Session-Registration headers present? | session-management.md |
| Cookie attribute analysis | HttpOnly/Secure/SameSite — finding only when chained | session-management.md |

## CHAINS (where the money is)

- CSRF → ATO (4x chained CSRFs writeup; JSON CSRF writeups)
- CORS → ATO (cors-misconfiguration-account-takeover writeups)
- Clickjacking → 2FA-disable
- Cracked JWT key → full ATO (infosecwriteups intel writeup)
- Pre-account takeover via unverified-email registration + reset
- Token replay cross-user → role swap → pre-account takeover (hunting-ideas IMPROPER_AUTHENTICATION bank)

## Resource map (load on the hunt)

| Flow | Session skill | skills2 | memory note | Playbook writeups (examples) |
|------|--------------|---------|-------------|------------------------------|
| login | hunt-brute-force, hunt-captcha-bypass | credential-attack, 403-bypass | credential-attacks.md | brute-force-uber/instagram, instabrute |
| register | hunt-ato | register-vulnerability checklist | registration-flow-abuse.md | pre-account takeover reports |
| forgot | hunt-forgot-password, hunt-host-header | reset-password checklist | account-takeover.md | host-header reset poisoning reports |
| MFA | hunt-mfa-bypass | 2fa-bypass checklist | mfa-bypass.md | 2fa-bruteforce, paypal 2fa bypass, persistence |
| session | hunt-session | — | session-management.md | logout invalidation, JWT session reports |
| oauth | hunt-oauth, hunt-saml | — | oauth.md | saml-github-15k, flickr oauth, airbnb oauth theft |
| chains | hunt-ato | chain-board | memory/patterns.md | 4x-csrf-chain, csrf-to-ato, cors-to-ato |

## FP traps on auth flows (from FP_DB / triage lessons)

- Rate-limit findings: distinguish hard-lockout vs shadow-throttle vs CAPTCHA-injection before claiming "no rate limit"
- Enumeration: response-shape sameness can be intentional; timing needs 30+ sample medians
- 2FA "bypass" claims: prove post-MFA state reached, not just a missing UI step
- Password-reset host-header: prove the LINK actually reaches the attacker (email received), not just reflection
