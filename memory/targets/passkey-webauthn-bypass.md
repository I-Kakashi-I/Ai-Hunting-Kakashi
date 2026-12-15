# Passkey / WebAuthn Bypass — vuln-class knowledge base

> Distilled 2026-11-09 from live web research (trending-techniques sweep). Reference material
> only — NOT a confirmed finding. Promote any specific instance through the normal
> Exploitability Gate (AGENTS.md §10) before reporting.
>
> Sibling of `memory/targets/mfa-bypass.md` (OTP/TOTP-focused) and `memory/targets/oauth.md` —
> this file is specifically about attacking WebAuthn/FIDO2/passkey flows, which is a fast-growing
> and under-tested surface since most testing methodology/tooling still assumes password+OTP MFA.

## Attacker Model

The 2025-2026 research consensus (SquareX DEF CON work, SpecterOps "Pass-the-Passkey" family,
Entra ID challenge-binding research) is consistent: passkey/WebAuthn CRYPTOGRAPHY itself is not
being broken. The attacks target the SURROUNDING PROCESS — the browser/OS environment that
mediates the ceremony, the relying party's validation of assertion metadata, and session/log
artifacts that leak a VALID signed assertion for replay. Three attacker-reachable surfaces:
(1) **downgrade/fallback abuse** — force or trick the user off the passkey path onto a weaker
method; (2) **assertion exposure/replay** — a signed WebAuthn assertion gets logged, cached, or
otherwise exposed in cleartext somewhere reachable, and nothing binds it to a single use/session/
tenant; (3) **relying-party validation gaps** — the RP skips checking fields (UV flag, origin,
challenge binding to session/tenant) that the WebAuthn spec makes available but doesn't force.

## Testing Checklist

1. Does the login flow offer a passkey AND a fallback (password, SMS OTP, email link)? If so,
   can the fallback be reached/forced WITHOUT first attempting (and failing) the passkey — i.e.,
   is "I don't have my passkey" presented as an equally-trusted path with no step-up friction?
2. Test whether a malicious/compromised browser extension or a client-side XSS elsewhere on the
   origin can intercept the `navigator.credentials.get()`/`.create()` call and substitute a
   forced-downgrade UI (password prompt) in its place — this doesn't require breaking WebAuthn,
   just owning the page/extension context the ceremony runs inside.
3. Check "immediate mediation" / conditional-UI alternate-method buttons — can policy settings or
   a manipulated request steer the user toward a non-WebAuthn credential path even when a
   passkey is registered and the RP intends to require it?
4. Relying-party validation gaps (test with a real captured assertion, modify fields, replay):
   - Is the `userVerification` (UV) flag in the assertion actually checked server-side, or just
     requested client-side and ignored on verification? (GitHub and eBay both had/fixed this.)
   - Is the `origin` field in the client-data JSON validated against the expected RP origin
     (not just checked for well-formedness)?
   - Is the authentication `challenge` bound to the SPECIFIC session/user/tenant that requested
     it, with a short TTL, or is it a generic, reusable, longer-lived value? (Entra ID's WebAuthn
     challenge was found valid for 5 minutes and NOT bound to session/user/tenant — enabling
     cross-context relay.)
5. Hunt for assertion/credential material leaking into logs: Windows Event Logging Service,
   application debug logs, error-tracking tools, browser extension storage, password-manager
   sync/export features — a leaked SIGNED assertion is directly replayable without needing to
   forge anything.
6. Test passwordless/Windows-Hello-style local-auth bypass: can the local biometric/PIN step be
   skipped entirely under some device-state condition (locked-but-unlocked session, remote
   desktop context, specific enterprise-join configuration)?
7. For FIDO2 security-key (not platform-passkey) flows specifically: confirm attestation/relay
   isn't trivially satisfied by a software-emulated authenticator when the RP expected hardware
   attestation.

## Technique / Payload Library

**Downgrade-via-compromised-extension (conceptual PoC path):**
```
1. Identify a browser extension with broad host_permissions installed in the target user's
   browser (or an XSS on the RP's own origin).
2. Hook navigator.credentials.get / .create before the page's real call fires.
3. Present a fake "passkey unavailable, use password" UI instead of invoking the real ceremony.
4. Harvest the password the user types into your substituted prompt.
```

**Challenge-binding probe (requires a captured, legitimate assertion flow to observe):**
```
1. Initiate a WebAuthn auth challenge for Account A.
2. Before completing it, initiate a second challenge for Account B (or a different tenant).
3. Attempt to complete Account A's ceremony using the challenge/response context issued for B.
4. If the RP accepts it: no session/user/tenant binding on the challenge -- relay primitive.
```

**UV-flag bypass probe:**
```
1. Capture a real WebAuthn assertion where UV=true.
2. Flip the UV flag byte in the flags field of the authenticatorData to false (or construct a
   synthetic assertion with UV=false if your test authenticator supports it).
3. Resubmit -- if the RP still accepts it as a verified/step-up-complete login, UV is unenforced
   server-side despite being requested client-side.
```

## Known False-Positive Patterns

- A password/SMS fallback option existing at all is NOT itself a finding — passkey-only
  enforcement isn't universally required; the finding is the fallback being reachable with LESS
  friction/verification than the passkey path would have required, or being silently preferred.
- Client-side-only UV enforcement that the RP never actually inspects server-side is the bug —
  simply observing a UV prompt in the browser UI is not proof the server checks the flag.
- A short-lived, single-session-bound challenge that merely LOOKS reusable (same string format
  across calls) is not a finding unless you've demonstrated actual cross-session acceptance.

## Evidence Requirements

- For downgrade attacks: a captured sequence showing the passkey ceremony being interceptable or
  bypassable to reach a weaker-auth outcome, with the weaker credential actually captured/usable.
- For replay/relay: the SAME signed assertion (or a challenge issued for context A) successfully
  authenticating a DIFFERENT session/user/tenant context, captured as raw request/response pairs.
- For validation-gap findings: a modified assertion (UV flipped, origin altered, or challenge
  reused across contexts) that the RP nonetheless accepts, with before/after request bodies.

## Sources

- [How Attackers Bypass Synced Passkeys](https://thehackernews.com/2025/10/how-attackers-bypass-synced-passkeys.html) — accessed 2026-11-09.
- [Passkey Downgrade Attacks: How Phishing Proxies Push Users to the Fallback](https://mojoauth.com/blog/passkey-downgrade-attacks-fallback-phishing) — accessed 2026-11-09.
- [Passkey Login Bypassed via WebAuthn Process Manipulation](https://www.securityweek.com/passkey-login-bypassed-via-webauthn-process-manipulation/) — accessed 2026-11-09, SquareX DEF CON research: compromised extension/XSS hijacks the WebAuthn API call itself, cryptography not broken.
- [CVE-2025-71400: better-auth passkey Auth Bypass Flaw](https://www.sentinelone.com/vulnerability-database/cve-2025-71400/) — accessed 2026-11-09, missing ownership check lets an authenticated user delete another user's passkeys (authz flaw, not a downgrade, but a related primitive worth checking on any passkey-management endpoint).
- [A Pass-the-Passkey Family of Attacks (SpecterOps, 2026)](https://specterops.io/wp-content/uploads/sites/3/2026/08/Pass-the-Passkey_A4_v2.pdf) — accessed 2026-11-09, 20+ techniques across Windows 11/Entra ID/browsers/password managers; key CVE-2026-34348 (signed WebAuthn assertions exposed in cleartext in Windows Event Logging Service, enabling replay); Microsoft's July 2026 updates disrupted the demonstrated replay chain.
- [Pass-the-Passkey Attacks Expose Windows 11 and Microsoft Entra ID](https://cybersecuritynews.com/pass-the-passkey-attacks/) — accessed 2026-11-09.
- [WebAuthn API hijack could enable passkey login bypass](https://www.scworld.com/brief/webauthn-api-hijack-could-enable-passkey-login-bypass) — accessed 2026-11-09.
- Entra ID WebAuthn challenge-binding finding (Dirk-jan Mollema, via secondary reporting in the above sources) — accessed 2026-11-09: challenge valid 5 minutes, not bound to session/user/tenant, enabling relay toward Primary Refresh Token acquisition. Verify against Mollema's primary writeup before citing directly.

Cross-refs: `memory/targets/mfa-bypass.md`, `memory/targets/okta-attack.md`, `memory/targets/m365-entra.md`, `memory/targets/account-takeover.md`.
