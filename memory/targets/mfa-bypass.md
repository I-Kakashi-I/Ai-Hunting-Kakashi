# MFA / 2FA Bypass — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting. See also `account-takeover.md`, `auth-bypass.md`,
> `credential-attacks.md`, `session-management.md`.

## Attacker Model
MFA is the second gate after password. Every bypass path either (a) proves the server never
actually re-checks MFA state on a given endpoint, (b) proves the OTP/code space is brute-forceable
or replayable, or (c) proves the workflow can be skipped/reordered. Standalone MFA bypass is High;
chained with a password oracle or stolen cookie it becomes Critical ATO.

## Testing Checklist
1. **Skip the step entirely** — login with valid creds, receive pre-MFA session/cookie, directly
   request a protected resource (`/dashboard`, `/api/me`) without completing MFA. 200 + user data = Critical.
2. **OTP replay** — complete a valid MFA flow once, log out, log back in, resubmit the SAME OTP. Accepted = not invalidated.
3. **Wrong-OTP response manipulation** — submit a bad OTP, intercept the response, flip `{"success":false}`→`true` or `401`→`200`, forward. Proceeds = client-side-only check.
4. **Null/blank/`000000` code** — submit empty/zero code directly; some apps treat missing field as "skip check".
5. **Referer/status-code spoof** — direct-navigate to the post-MFA URL; if blocked, set `Referer` to the MFA page URL.
6. **Backup-code abuse** — same response/status manipulation + brute-force techniques against backup codes; check reuse after exhaustion.
7. **Session-boundary confusion ("session permission")** — in ONE session, start the MFA flow on your own account AND the victim's; complete MFA on yours, then try to proceed on the victim's flow. If the backend sets a session-wide boolean "MFA passed" rather than binding it to the specific account, this bypasses the victim's MFA.
8. **"Remember device" trust escalation** — complete MFA once, capture the device-trust cookie, present it from a different IP/browser. Accepted = device trust not bound to IP/UA.
9. **MFA disable without password re-check** — enable MFA, then disable it while entering a correct 2FA/backup code but a WRONG password; if disable still succeeds, password isn't checked.
10. **Email-mode downgrade** — if app offers `mode: sms` vs `mode: email` factor selection in the request body, try switching the mode param + `secureLogin:false` mid-flow.
11. **Enabling 2FA doesn't kill old sessions** — enable 2FA in session A, check if session B (already-open, pre-2FA) still works; if a prior session was compromised, enabling 2FA should not leave it alive.
12. **CORS/XSS-exposed backup codes** — if backup codes are retrievable via a GET endpoint, any CORS misconfig or XSS lets an attacker pull them with just username/password known.
13. **Clickjacking the 2FA-disable button** — iframe the disable-2FA settings page; if frameable, chain with social engineering.

## Technique / Payload Library

**Pattern 4 — Partial/prefix-oracle validation (collapses 10^6 brute to ~60 guesses):**
If a full guessed code is rejected, test whether the server validates digit-by-digit. Submit `otp=1`,
then `otp=12`, etc., in the SAME session (re-login regenerates the OTP, destroying progress) — a
different response/success-flag on a correct prefix vs wrong leaks correctness one chunk at a time.
Some apps award success on ANY correct prefix outright — sweep `otp=0..9` before giving up.

**Pattern 1 — No rate limit on OTP (ffuf):**
```bash
ffuf -u "https://target.com/api/verify-otp" -X POST -H "Content-Type: application/json" \
  -H "Cookie: session=YOUR_SESSION" -d '{"otp":"FUZZ"}' \
  -w <(seq -w 000000 999999) -fc 400,429 -t 5
```

**Pattern 5 — Race condition on OTP verification (TOCTOU):**
```python
import asyncio, aiohttp
async def verify(session, otp):
    async with session.post("https://target.com/api/mfa/verify", json={"otp": otp}) as r:
        return r.status, await r.text()
async def race():
    async with aiohttp.ClientSession(cookies={"session":"YOUR_SESSION"}) as s:
        # fire 20-30 concurrent submissions of the SAME OTP — 2 is not enough, almost
        # always resolves sequentially as "already-used" (false negative). Best as a
        # single-packet/HTTP-2-stream attack (Turbo Intruder) for a tight TOCTOU window.
        results = await asyncio.gather(*[verify(s, "123456") for _ in range(30)])
```

**Pattern 2 (full keyspace reachability math):** severity rests on 10^6 being REACHABLE, not on a
101-code probe. State throughput × code-lifetime vs 10^6 in the report (e.g. 50 req/s sustained →
~2.8h expected hit — that IS the impact, do not actually exhaust it against a third party).

## Known False-Positive Patterns
- Standalone MFA bypass that only works when the attacker ALREADY has the victim's password is High,
  not Critical — the chain-with-password-oracle or chain-with-cookie-theft variant is what makes it Critical.
- "No rate limit" claimed from a clean 101-code probe alone is not proof — run the shadow-throttle
  seed test (a known-good value must still authenticate under burst load) before concluding no limit exists.
- A 2-request race test is NOT sufficient to prove/disprove a TOCTOU window; sequential resolution is
  the expected (non-bug) outcome at low concurrency.

## Evidence Requirements
A session token or protected-resource data returned WITHOUT completing MFA (or with a reused/forged
OTP) confirms the bypass. For race conditions: capture the full set of concurrent responses showing
>1 "success" for the same OTP. For replay: show the second use returning a successful state change,
not just 200.

## Related Writeups
- `2fa-related-issues-2fa-bypass-via-logical-rate-limiting-bypass.md`
- `2fa-related-issues-bypass-2fa-in-a-website.md`
- `2fa-related-issues-bypass-hackerone-2fa.md`
- `2fa-related-issues-facebook-bug-bounty-how-i-was-able-to-enumerate-instagram-acc.md`
- `2fa-related-issues-how-i-abused-2fa-to-maintain-persistence-after-password-recov.md` — 2FA abused to survive a password reset (persistence, not just bypass)
- `2fa-related-issues-how-i-cracked-2fa-with-simple-factor-bruteforce.md`
- `2fa-related-issues-how-i-hacked-40k-user-accounts-of-microsoft-using-2fa-bypass.md`
- `2fa-related-issues-how-to-bypass-2fa-with-a-http-header.md`
- `2fa-related-issues-instagram-account-is-reactivated-without-entering-2fa.md`
- `2fa-related-issues-weird-and-simple-2fa-bypass.md`
- `authentication-bypass-2fa-paypal-bypass.md`
- `authentication-bypass-instagram-multi-factor-authentication-bypass.md`

## Sources
skills2/2FA Bypass/2FA bypass.md, skills2/hunt-mfa-bypass/SKILL.md, writeups/index.md
