# Session Management — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote through the Exploitability Gate (AGENTS.md §10) before
> reporting. See also `account-takeover.md`, `mfa-bypass.md`, `jwt.md`.

## Attacker Model
Session fixation leading to an admin/SSO-user hijack, and a session surviving a password change,
are the two highest-paid bugs in this class — both deliver persistent ATO that defeats the victim's
own remediation attempt ("I think I was hacked, let me reset my password" doesn't actually revoke
the attacker). Every invalidation/fixation claim must be proven with TWO real captured sessions
(attacker A, victim B you control) — never hardcoded placeholder strings — and a body-diff, never a
bare status-code check.

## Testing Checklist
1. **Session fixation (no regeneration on login)** — capture a pre-auth session cookie, authenticate
   while carrying it, compare pre/post values. Unchanged value that now returns authenticated data = fixation.
   Stronger variant: FORCE an arbitrary attacker-chosen session ID and see if the server accepts it as the post-auth ID.
2. **No invalidation on logout** — capture live session, call logout, replay the OLD cookie value
   (not the jar, which logout may have overwritten) against a protected endpoint. 200 + identity data = finding.
3. **No invalidation on password/email change (persistent-ATO core)** — log the SAME test account in
   as session A and session B separately; B changes the password; replay A's OLD session. 200 +
   identity data = sibling session survives credential rotation. Repeat for email-change and "logout all devices".
4. **Cookie attribute analysis** — missing `HttpOnly` (finding only when chained to a real XSS/DOM
   sink), missing `Secure` (chain with TLS downgrade), `SameSite=None`/missing (CSRF reachability),
   `SameSite=Lax` bypassable via sibling-subdomain top-level navigation (CVE-2024-22424 class),
   absence of `__Host-`/`__Secure-` prefix (precondition for fixation).
5. **Session-ID entropy** — collect 200+ freshly issued IDs (use `-L`, a 302 /login often sets the
   cookie on the redirect target not the first response); check for duplicates (catastrophic),
   sequential/monotonic structure, decodable userId/timestamp/PID, and bit-entropy via `ent`/Sequencer.
   NIST wants ≥64 bits — 10 samples is far too few to claim anything.
6. **JWT-as-session** — decode header+payload; missing `exp` = no expiry; missing `jti` = server
   cannot maintain a revocation list. Logout then replay the SAME JWT against a protected endpoint —
   still works = tokens aren't server-revocable, logout is cosmetic. Body-diff to rule out a cached 200.
7. **Refresh-token rotation & reuse-detection** — rotate once (RT1→RT2), then REPLAY the old RT1.
   Per OAuth Security BCP, replay should kill the WHOLE token family — confirm RT2 also stops working
   after the RT1 replay. If RT1==RT2 (no rotation) or RT2 survives the replay, that's the bug.
8. **OAuth/SSO session linkage** — log out at the IdP only, replay the app session cookie; still 200
   with user data = single-logout gap (app session outlives IdP session).
9. **DBSC (device-bound session) downgrade** — if responses carry `Sec-Session-Registration`/`Sec-Session-Id`,
   strip the device-bound proof header and replay the plain cookie; accepted = device-binding is advisory, not enforced.
10. **Parameter pollution on session-scoped IDs** — if a cookie carries `user_id=`, try adding a
    SECOND `user_id=` param with the victim's value (`user_id=attacker&user_id=victim`) to see which
    wins or whether both get merged.
11. **Session puzzling** — same session variable reused for multiple unrelated purposes; probe
    whether completing one flow (e.g. a lower-trust action) sets a boolean later read as "fully authenticated" elsewhere.

## Technique / Payload Library

```bash
# Robust session-cookie extractor from a curl Netscape jar (handles #HttpOnly_ prefix, any cookie name)
get_cookie () {
  local jar="$1" re="${2:-session|sid|sess|JSESSIONID|connect\.sid|PHPSESSID|laravel_session}"
  awk -v re="$re" '/^#HttpOnly_/{sub(/^#HttpOnly_/,"")} /^#/{next} NF>=7 && $6 ~ re {print $6"="$7}' "$jar" | tail -1
}

# Fixation test
curl -s -L -c "$JAR_A" "https://$TARGET/login" -o /dev/null
PRE=$(get_cookie "$JAR_A")
curl -s -L -c "$JAR_A" -b "$JAR_A" -X POST "https://$TARGET/login" -d "username=attacker@example.com&password=CorrectHorse1" -o /dev/null
POST=$(get_cookie "$JAR_A")
# PRE == POST and now authenticated => fixation

# Password-change invalidation (two-session rule)
curl -s -L -c "$JAR_A" -X POST "https://$TARGET/api/login" -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null
SESSION_A=$(get_cookie "$JAR_A")
curl -s -L -c "$JAR_B" -X POST "https://$TARGET/api/login" -d '{"email":"victim@example.com","password":"OldPass!1"}' -o /dev/null
curl -s -L -b "$JAR_B" -X POST "https://$TARGET/api/change-password" -d '{"old_password":"OldPass!1","new_password":"BrandNew!2"}' -o /dev/null
curl -s -L -H "Cookie: $SESSION_A" "https://$TARGET/api/profile" -w '\n[%{http_code}]'   # replay OLD session A

# Refresh-token reuse-detection
RT1=... ; R2=$(curl -s -X POST "https://$TARGET/auth/refresh" -d "{\"refresh_token\":\"$RT1\"}")
RT2=$(jq -r '.refresh_token' <<<"$R2")
curl -s -X POST "https://$TARGET/auth/refresh" -d "{\"refresh_token\":\"$RT1\"}"  # replay RT1
curl -s -X POST "https://$TARGET/auth/refresh" -d "{\"refresh_token\":\"$RT2\"}"  # did RT1 replay kill RT2?
```

## Known False-Positive Patterns
- A bare 200 is NOT proof of a surviving session — a cached/edge 200 or a generic SPA shell returns
  200 for everyone. Always body-diff against an authenticated baseline AND run a garbage-cookie
  negative control (must FAIL) to prove the endpoint is actually session-gated.
- A value CHANGE in the readable cookie is not automatically safe — some apps rotate the visible
  cookie but key the real session off a second, stable cookie. Diff the FULL `Set-Cookie` set.
- Missing `HttpOnly`/`Secure`/`SameSite` alone is a POLICY observation, Low/Informational — only
  escalate to High once paired with a real exploit primitive (XSS, MITM, CSRF).
- A long random-LOOKING token is not proof of entropy strength; a short token can still be fine.
  Measure, don't eyeball.

## Evidence Requirements
Two real captured sessions (A, B) from an actual login flow; body-diff of the "surviving" response
against the authenticated baseline; a negative control (garbage cookie) that correctly fails;
re-test from a second IP / after a short delay to rule out edge-caching or IP-pinned lazy expiry.

## Related Writeups
- `cross-site-scripting-xss-chaining-self-xss-with-ui-redressing-leading-to-session.md`
- `cross-site-scripting-xss-xss-to-session-hijacking.md`
- `direct-object-reference-idor-hacking-facebooks-legacy-api-part-2-stealing-user-s.md` — IDOR → session/credential theft

## Sources
skills2/hunt-session/SKILL.md, skills2/Cookie  Attack/cookie.md, writeups/index.md
