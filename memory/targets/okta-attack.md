# Okta-as-IdP Attack Chain — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus. Reference material only — NOT a confirmed finding.
> Promote through the Exploitability Gate (AGENTS.md §10) before reporting. Only relevant when
> recon shows an Okta tenant in play; see `m365-entra.md` for the Entra/M365 sibling, `oauth.md`
> and `account-takeover.md` for the broader chains this feeds.

## Attacker Model
Enterprise orgs run Okta instead of (or alongside) Entra ID as IdP. Trigger when DNS/TLS/redirect
shows `<tenant>.okta.com`, `<tenant>.okta-emea.com`, `<tenant>.oktapreview.com`, `/signin/customize`,
or `auth-js-sdk` in page JS. **Every publicly-documented Okta breach (LAPSUS$, HAR-file leak,
Scattered Spider) hit the TRUST RELATIONSHIPS around Okta — third-party support, help-desk
verification, customer-uploaded artifacts, federated IdPs — not Okta's product code.** Map those
trust edges first.

## Testing Checklist
1. **Tenant discovery** — guess `<tenant>.okta.com`/`.okta-emea.com`/`.oktapreview.com` from brand
   name variants; check CNAME records on `sso.`/`login.`/`auth.`/`okta.` subdomains; follow redirects
   from the corporate app's login page.
2. **User enumeration** — `/api/v1/authn` differential is LARGELY HARDENED as of 2024+ (uniform
   "Authentication failed" on most tenants) — verify freshness per engagement (1 known-existing +
   1 known-not-existing username, byte-compare responses) before relying on it. OIDC
   `/v1/authorize?login_hint=` redirect differential sometimes still works.
3. **Authentication flow / factor enumeration** — POST to `/api/v1/authn` with an invalid password
   reveals the configured MFA factor list (`push`, `token:software:totp`, `sms`, `call`, `email`,
   `question`, `webauthn`) — ranks phishing-resistance: `webauthn` resistant; `question`/`sms`/`push`/`email`/`totp` all phishable.
4. **Password spray with Okta-specific lockout discipline** — Okta default lockout is 10 failed
   sign-ins (sometimes stricter, 3); use ≤2 attempts per user lifetime per engagement; stop on first
   `MFA_REQUIRED`/`PASSWORD_EXPIRED`/`SUCCESS` (password is valid) or on exceeding the LOCKED rate.
5. **OIDC redirect_uri tampering** — fetch `/.well-known/openid-configuration`, test the standard
   redirect_uri bypass list (userinfo-delimiter, subdomain-extension, path-traversal) against
   `/oauth2/v1/authorize`; any 302 with the attacker URL in `Location` = open-redirect → auth-code theft chain.
6. **Per-app SAML SP metadata check** — `/app/<app_id>/sso/saml/metadata` for every known app ID;
   flag `AuthnRequestsSigned="false"` and `WantAssertionsSigned="false"` → feed to `hunt-saml`/XSW.
7. **Post-compromise admin API surface** (only with a valid cred + completed MFA token) — `/api/v1/users`,
   `/api/v1/groups`, `/api/v1/apps`, `/api/v1/logs` (audit log) via `Authorization: SSWS <token>`.
8. **Push-fatigue detection-only check** — confirm the push factor exists and is reachable; DO NOT
   loop/hammer it without explicit phishing/social-engineering scope sign-off.

## Technique / Payload Library

```bash
# Auth flow / factor enumeration
curl -sk -X POST "https://<tenant>.okta.com/api/v1/authn" -H "Content-Type: application/json" \
  -d '{"username":"<valid_user>","password":"_test_invalid_pw"}' | python3 -m json.tool

# Status codes: 200 MFA_REQUIRED or PASSWORD_EXPIRED = password VALID; 401 E0000004 = ambiguous
# (Okta unifies invalid-user/invalid-pw); 401 E0000119 = locked; 429 = rate-limited.

# redirect_uri tampering
for ruri in "https://attacker.example.com/" "https://target.com.attacker.com/" \
    "https://target.com@attacker.com/" "//attacker.com/"; do
  curl -sk -o /dev/null -w "%{http_code}\n" \
    "https://<tenant>.okta.com/oauth2/v1/authorize?client_id=<client>&response_type=code&scope=openid&redirect_uri=$(python3 -c "import urllib.parse;print(urllib.parse.quote('$ruri'))")"
done
```

### Common tenant-config tells
`<tenant>.okta.com/api/v1/iam/orgs` returns 401 (not 404) = IAM admin API enabled; `customize/sign-in`
reachable anonymously = brand customization public (intel); multiple `*.okta.com` SAN certs = multi-tenant
org; `oktapreview.com` subdomain = weaker-security sandbox tenant.

## Known False-Positive Patterns
- Citing `/api/v1/authn` username enumeration as reliable in 2024+ without first re-verifying on the
  current engagement (1 known-existing vs 1 known-not-existing, byte-compared) — Okta hardened this.
- MFA-fatigue / push-bombing executed without explicit phishing-scope sign-off — it's social
  engineering, document the vector's existence, don't execute it.
- Using Entra-style spray pacing on Okta — Okta's anti-automation tuning differs; rate-limit triggers faster.
- Confusing `*.oktapreview.com` (non-prod sandbox) with the production tenant when assigning severity.

## Evidence Requirements
AADSTS-equivalent status-code evidence (MFA_REQUIRED/PASSWORD_EXPIRED proving password validity),
factor-list JSON from the authn response, and — for any admin-API-surface finding — the actual
SSWS-token-authenticated request/response pair.

## Disclosed Cases (for report citation / chain-scoping analogs)
- Okta + Sitel/Sykes LAPSUS$ supply-chain breach (Jan 2022) — third-party support access, no MFA on inbound VPN.
- Okta Customer Support HAR-file leak (Sep-Oct 2023) — session cookies in uploaded HAR files replayed, no IP/device binding.
- Scattered Spider / Octo Tempest Okta cross-tenant impersonation (2022-2024) — help-desk social engineering → Super-Admin → rogue inbound-federation IdP → arbitrary NameID impersonation (MGM/Caesars, $100M+ losses).
- Okta cross-origin auth credential stuffing (Apr-May 2024) — unregistered-origin credential stuffing on Customer Identity Cloud.
- CVE-2024-0981 — AD/LDAP DelAuth bcrypt 72-byte truncation cache-key collision (rare pure-product Okta CVE).
- Okta Verify iOS push-response bypass (CVE-2024-10327) — "No, it's not me" and "Yes" buttons both approved auth.
- Varonis "CrossTalk" (tenant-bounded sender identity not enforced on outbound mailer) + "Secret Agent" (AD-agent SSWS recoverable from disk).
- Stealer-malware session-cookie theft (2022-2024 ongoing) — `sid` cookie exfil, no IP/device binding, bypasses MFA entirely (already-completed session).

## Related Skills
`m365-entra.md` (hybrid-org Okta→Entra federation pivot), `oauth.md` (OIDC mechanics), `jwt.md`/`saml.md`
(assertion forgery once admin access is obtained), `credential-attacks.md` (spray discipline).

## Sources
skills2/okta-attack/SKILL.md
