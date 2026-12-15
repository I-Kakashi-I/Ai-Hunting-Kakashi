# Microsoft 365 / Entra ID Attack Chain — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus. Reference material only — NOT a confirmed finding.
> Promote through the Exploitability Gate (AGENTS.md §10) before reporting. Only relevant when
> recon shows M365/Entra in play (`autodiscover.*`, `login.microsoftonline.com` redirects,
> `*.onmicrosoft.com`, `*-my.sharepoint.com`). See `okta-attack.md` for the Okta sibling,
> `oauth.md`/`saml.md` for downstream federation chains.

## Attacker Model
Credential validity and Conditional Access (CA) enforcement are SEPARATE questions — many AADSTS
error codes prove the password is correct even though no token was ever issued. Smart Lockout is
a per-user counter shared across ALL auth flows (ROPC+SAML+IMAP+EWS+SMTP+device-code); a SEPARATE
IP-reputation anti-spray layer exists independent of per-user lockout and is tripped by
**concurrency**, not attempt count — this is the single most consequential operational trap in this class.

## Testing Checklist
1. **Tenant discovery** — run tenant recon against every owned domain (sister brands may have
   SEPARATE tenants with separate lockout policy/CA config — don't assume one spray covers all).
   Check `Federation Information.Namespace Type`: `Managed` (cloud-only, ROPC works) vs `Federated` (ADFS/Okta, different attack).
2. **AADSTS code triage** — memorize the table below; codes {53003, 50076, 50079, 50158, 530003}
   ALL mean the password is correct even without a token — document as confirmed-valid.
3. **User enumeration — verify freshness, don't trust stale 2022-era techniques.** `getuserrealm.srf`,
   `GetCredentialType`, and `autodiscover.json` are HARDENED (identical response regardless of
   existence) as of ~2024. The OneDrive personal-site differential (302 vs 404) STILL WORKS as of
   2026-05 — zero auth attempts, zero lockout impact, re-verify shelf-life before relying on it.
4. **Functional/service-account identification** — cross-reference OneDrive 404 (no license) with
   ROPC AADSTS50126 (valid password, no MFA code returned) → "functional account" class
   (`noreply@`, `purchase@`, `accounts@`, `postmaster@`) frequently CA/MFA-exempt — prime password-guessing target.
5. **Smart Lockout math discipline** — hard cap ≤2 attempts per user LIFETIME per engagement (often
   1); atomic state-file writes; NEVER parallelize ROPC requests — serial + 1.5-5s jitter only.
   Concurrency trips the SEPARATE IP-reputation layer, producing mass false AADSTS50053 that
   contaminates existence data and burns your 1/user cap irrecoverably.
6. **Active-attacker detection (free byproduct)** — if AADSTS50053 (LOCKED) appears on multiple
   users despite your 1-attempt cap, you did NOT cause it (1<10) — an external attacker is actively
   spraying the tenant RIGHT NOW. Cluster locked usernames alphabetically (sorted-list signature);
   diff lockout count start-to-end of your run; report immediately — this is the highest-impact byproduct of any M365 engagement.
7. **Conditional Access bypass exploration** — try alternate ROPC client_ids (Graph PowerShell,
   Azure CLI, Office — CA can be per-app), alternate resource audiences (graph.microsoft.com vs
   outlook.office.com vs management.azure.com — CA can be per-resource), legacy EWS/IMAP/POP3/SMTP
   (mostly disabled post-Oct-2022 but per-account exceptions exist), FOCI refresh-token reuse across sibling client IDs.
8. **SAML SSO browser-flow validation** — when ROPC returns AADSTS53003 (CA-blocked), walk the SAML
   SSO flow via a real/headless browser to capture Microsoft's `ConvergedConditionalAccess` page as
   definitive screenshot evidence that the credential is valid.
9. **Federation pivot check** — if `getuserrealm` returns `NameSpaceType: Federated` with AuthURL
   pointing at `*.okta.com`, pivot entirely to `okta-attack.md` — Okta ATO can reach M365 via SAML
   assertion without ever touching `login.microsoftonline.com` directly, often bypassing Entra CA.

## Technique / Payload Library

### AADSTS code reference (memorize — password-validity signal, not just error)
| AADSTS | Meaning | Lockout counted? | Action |
|---|---|---|---|
| 50034 | User does not exist | No | Skip, remove from list |
| 50126 | Invalid username/password | Yes | User exists |
| 50053 | Smart Lockout | No (already locked) | Pre-existing → possible active-attacker signal |
| 53003 | CA blocked token issuance | Yes | **PASSWORD VALID** |
| 50076 / 50079 | MFA / strong-auth required | Yes | **PASSWORD VALID** |
| 50158 | External (federated) auth required | Yes | **PASSWORD VALID** |
| 530003 | Device-state (compliant device) required | Yes | **PASSWORD VALID** |

### OneDrive user-enumeration differential (zero lockout risk)
```http
GET /personal/<user>_<domain>_com/_layouts/15/onedrive.aspx HTTP/1.1
Host: <tenant>-my.sharepoint.com
```
302 → user EXISTS (redirect to Authenticate.aspx). 404 → does NOT exist. Secondary oracle:
`Sprequestduration` header ~40ms for existing users vs ~600ms for non-existent. Requires SharePoint
provisioned for the tenant; license-dependent false negatives possible.

### ROPC single-attempt validator (JSON-parse, never substring-match)
```python
body = urllib.parse.urlencode({
    "resource": "https://graph.windows.net",
    "client_id": "1b730954-1685-4b74-9bfd-dac224a7b894",  # Microsoft Graph PowerShell
    "grant_type": "password", "username": email, "password": password, "scope": "openid",
}).encode()
# on HTTPError: read body, parse JSON, check "AADSTS#####" substring in error_description to classify
# on success: body = json.loads(r.read()); if "access_token" in body (dict key check, NEVER substring)
```
**CRITICAL TRAP:** an AADSTS50076 (MFA-required) error body contains a literal `"access_token"`
substring INSIDE the `claims` CA-step-up-challenge JSON. A naive `if "access_token" in raw_body:`
substring check false-positives every MFA-blocked attempt as a successful token issuance — always
`json.loads` first, then check the parsed dict's top-level key.

### Pacing (non-negotiable)
Serial only, 1.5-5s jitter, NEVER concurrent. Kill-switch: >~5 AADSTS50053 in a run capped at 1/user
means you tripped IP-reputation anti-spray (not real per-user locks, mathematically impossible) —
stop, diagnose, pace down or rotate IP before continuing.

## Known False-Positive Patterns
- Substring-matching `"access_token"` in a raw OAuth error body — always parse JSON first.
- Treating `getuserrealm.srf`/`GetCredentialType`/`autodiscover.json` as live enumeration oracles —
  hardened as of ~2024, verify freshness before relying on any of them.
- Assuming one tenant-wide spray covers sister-brand domains — each may be a fully separate tenant
  with its own lockout policy and CA config.
- Claiming a CA-bypass from a parallelized/concurrent run without controlling for the IP-reputation layer.

## Evidence Requirements
AADSTS code + raw error body (parsed, not substring-matched) proving password validity; for
CA-bypass claims, a screenshot/HTML capture of the actual `ConvergedConditionalAccess` page via SAML
browser flow; engagement JSONL log (timestamp, email, pw-first-4-hash, status, attempts-used) as the
audit trail for any lockout/active-attacker finding.

## Trending additions -- 2026-11-09 -- web research

- **Cross-tenant actor-token flaw (CVE-2025-55241)**: legacy Azure AD Graph API accepted
  impersonation/actor tokens without validating which TENANT minted them — a token legitimately
  issued inside the attacker's own tenant was accepted globally to impersonate users in ANY other
  Entra tenant. Fixed by Microsoft July 2025; no reported in-the-wild abuse. Test angle: for any
  Entra-integrated target exposing actor/service/impersonation tokens, confirm the consuming
  service validates the token's origin-tenant claim, not just its signature. Full testing
  checklist and cross-tenant probe methodology lives in `memory/targets/multi-tenant-isolation.md`
  (new file) — this is a cross-TENANT variant distinct from the per-user checks already in this
  file's main sections above.

## Related Skills
`okta-attack.md` (hybrid-org federation pivot), `oauth.md`, `saml.md`, `credential-attacks.md`,
`multi-tenant-isolation.md` (CVE-2025-55241 actor-token detail).

## Sources
skills2/m365-entra-attack/SKILL.md
