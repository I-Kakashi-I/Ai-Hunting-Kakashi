# JWT — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-jwt-crypto.md for the full playbook.

## Entry points to check
- [ ] Every `Authorization: Bearer eyJ...` token and JWT stored in a cookie
- [ ] Token issuance endpoint (login, refresh, SSO callback) — check claims included (role, tenant)
- [ ] Any service that validates a JWT issued by a DIFFERENT, less-trusted service (token-audience
      confusion between microservices)
- [ ] `kid` (key ID) header usage — check if it's used to look up a key file path or JWKS URL that
      might be attacker-influenceable

## Quick tests
- [ ] Decode header+payload at jwt.io or via `burp.base64_decode` — check `alg`, `kid`, `jku`
- [ ] `alg: none` — strip signature entirely, see if server still accepts the token
- [ ] RS256→HS256 key-confusion: re-sign the token as HS256 using the server's PUBLIC key as the
      HMAC secret (works when the verifier doesn't pin the expected algorithm)
- [ ] Tamper a claim (role, user_id, tenant_id) and see if signature validation actually runs
      before the claim is trusted
- [ ] Check token expiry (`exp`) enforcement and whether revoked/logged-out tokens are still
      accepted (no server-side revocation list)

## Red flags that mean "stop and go deep"
- [ ] Server accepts a token with `alg: none` or a tampered signature
- [ ] `kid` header value is reflected into a file path or URL the server fetches to find the key
- [ ] A claim change (e.g. `"role":"admin"`) is honored without the signature actually re-validating

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Server appears to accept a tampered token but the tampered claim isn't actually USED for any
  authorization decision downstream (dead claim, cosmetic only)
- `alg: none` rejected correctly, but the tester mis-encoded the token (wrong base64url padding)
  and mistook the resulting generic 400 for a "secure" response — always confirm the 400 is an
  actual algorithm rejection, not a malformed-token parse error

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: skills2/hunt-jwt-crypto, skills2/argus (jwt-scan tool), writeups/processed/sample-jwt-alg-confusion.md

### Extended forging techniques (beyond alg:none / RS256->HS256 already above)
- **`alg` case variants**: some verifiers reject lowercase `none` but accept `None`/`NONE`/`nOnE` —
  always try case permutations before concluding alg:none is patched.
- **`kid` header path/SQLi/SSRF injection**: if the verifier loads the HMAC/verification key from a
  file path or DB row named by `kid`, traverse out (`kid: "../../../../../../dev/null"`, secret =
  empty string, sign HS256 with it) or inject SQLi/SSRF through the `kid` value if it reaches a
  DB lookup or outbound fetch.
- **`jku` / `x5u` header injection (RS256)**: host your own JWKS with an attacker-controlled public
  key, point the token's `jku`/`x5u` header at it, sign with the matching private key. If the
  verifier allowlists `jku` hosts, chain an open-redirect or SSRF-reachable path on the TARGET's own
  domain so the fetch resolves to your JWKS anyway.
- **`jwk` self-signed key injection (RS256)**: embed your own RSA public key directly in the
  header's `jwk` claim, sign with the matching private key. Works when the verifier trusts an
  embedded `jwk` without checking provenance/allowlist.
- **`exp`/`nbf` removal or far-future manipulation**: many validators skip expiry checks entirely
  if `exp` is absent; combine with any forging technique above.
- **Cross-tenant claim injection**: identify tenant-scoping claims (`org_id`, `tenant`,
  `account_id`, `workspace_id`, `customer_id`) in a decoded real token and swap to another
  tenant's value — this is IDOR-via-JWT-claims; works best stacked on alg:none or a cracked secret.
- **Offline HMAC secret cracking**: `hashcat -a 0 -m 16500 <jwt_file> rockyou.txt` or
  `jwt_tool <token> -C -d wordlist.txt`; once cracked, forge any token with that secret.
- **Automation**: `jwt_tool <token> -X a` (tries all known forgery modes), `nuclei -u <url> -t jwt/`,
  or the argus `tools/jwt_scanner.py "$TOKEN" --analyze|--alg-none|--confuse|--crack`.
- **Drive-to-admin discipline**: a forge that only reloads YOUR OWN account is not the finding — it
  only proves the mechanism. Immediately re-forge toward an admin identity/claim (`sub`, `role`,
  `isAdmin`, `username` — match names from a decoded real token) and hit an admin-only endpoint.
  Proof of impact = reading/altering ANOTHER identity's data with the forged token, not a bare 200.
- **XSS via JWT reflection**: if a URL param like `?jwt=<token>` is decoded server/client-side and
  rendered into the page without encoding, a JWT whose claim VALUE contains an XSS payload becomes
  a self-contained stored/reflected XSS delivery vector — no separate injection point needed.
  Cross-reference `memory/targets/xss.md`.

### FP traps (extend the existing list above)
- A "cracked" HMAC secret that doesn't actually re-sign a token the server accepts is a false
  crack — verify end-to-end by sending the forged token, not just confirming the wordlist hit.
- `kid`/`jku`/`jwk` injection accepted by the verifier but the resulting identity change has no
  downstream authorization effect (dead claim) — same FP shape as the tampered-claim trap above.

### Related writeups
- `writeups/processed/sample-jwt-alg-confusion.md` — JWT algorithm confusion via public key used
  as the HMAC secret (textbook RS256->HS256 key confusion, confirms the technique pays in practice).

## Trending technique additions -- 2026-11-09 -- web research

> 2026 was a heavy year for JWT library-level CVEs — all are variants of the same root cause already
> flagged above ("letting the token's own header/format decide how verification runs"), but each is a
> DIFFERENT concrete surface to test beyond alg:none / RS256-HS256 / kid-injection / jku-jwk. Treat this
> as an expanded format-confusion checklist, not a new attack family.

**Format-confusion testing checklist (run all of these, not just alg:none):**
1. **Empty/malformed-signature on unrecognized `alg`** (HarbourJwt CVE-2026-23993 pattern): set `alg`
   to a string the verifier doesn't recognize (`"alg":"HS999"` or a typo'd algorithm name) — some
   implementations return an EMPTY byte slice/string for the signature instead of erroring, and accept
   it. Test both a garbage `alg` AND an empty signature field together.
2. **JWK-as-HMAC-secret confusion** (PyJWT CVE-2026-48526): if the verifier accepts a `jwk`-formatted
   key object for HMAC verification, feed it a JWK structure where the raw JSON serialization of the key
   object itself becomes the HMAC secret — distinct from the already-documented `jwk`-header
   self-signed-RSA-key trick; this one targets HMAC-mode key-parsing, not RSA trust.
3. **Leading-whitespace / incomplete-regex key-type bypass** (fast-jwt CVE-2026-34950): prefix the
   `alg` string or the key material with leading whitespace (`" RS256"`, or a key beginning with
   `\n-----BEGIN`) — some algorithm-type-detection regexes anchor at the start of string without
   trimming, so a leading-whitespace variant slips past a "reject HMAC-signed-with-RSA-key" guard that
   was patched for the non-whitespace case only.
4. **Nested JWE-wrapped unsigned JWT** (pac4j-jwt CVE-2026-29000, CVSS 10.0 — the most severe of this
   batch): if the target decrypts a JWE token and then trusts the DECRYPTED payload as an already-verified
   JWT without re-checking its OWN signature, wrap a `PlainJWT` (unsigned, `alg: none`-equivalent) inside
   a JWE encrypted with the server's PUBLICLY DISTRIBUTED RSA public key (routine for JWE — encryption
   keys are meant to be public) — the server decrypts successfully (it has the private key) and, if it
   skips re-verifying the inner JWT's own signature, treats the attacker-controlled unsigned claims as
   trusted. Test on ANY stack using nested JWE+JWS ("JWT inside a JWT") for sensitive claims.
5. **Edge-runtime middleware trusting `alg` to pick verification mode** (Hono CVE-2026-22817, CVSS 8.2):
   if middleware reads `alg` from the token header and switches its OWN verification function
   accordingly (rather than the application pinning one algorithm server-side), it's vulnerable even if
   the underlying crypto library itself is fine — this is an application-wiring bug, not a library bug,
   so check the app's verification call site even when the JWT library itself is patched.
6. **Audience-claim type confusion** (academic, "Chai" paper, NDSS-adjacent 2026 research): a malformed
   `aud` claim (array vs. string, or a coercible type like a number) can be coerced by some libraries
   into a representation their audience-membership check treats as a match for ANY audience — test
   non-string/array `aud` claim shapes (`"aud": 0`, `"aud": true`, `"aud": {}`) alongside the existing
   cross-tenant claim-swap technique already documented above.

**Mass-CVE context:** NDSS 2026's "JWTeemo" systematic study found 31 previously-unknown JWT
implementation bugs (20 CVE'd) across libraries — the pattern repeats because each library/language
reinvents header-driven algorithm dispatch. When hunting a new stack, assume its JWT library has NOT
been covered by this research yet and run the full checklist above rather than trusting "JWT libraries
are mature now."

Sources: [JWT Algorithm Confusion Attacks: CVE-2026-22817, CVE-2026-27804, CVE-2026-23552](https://dev.to/iamdevbox/jwt-algorithm-confusion-attacks-cve-2026-22817-cve-2026-27804-and-cve-2026-23552-fix-guide-4ac4), [PyJWT CVE-2026-48526: JWK Algorithm Confusion](https://zeropath.com/blog/cve-2026-48526-pyjwt-jwk-algorithm-confusion), [CVE-2026-29000, pac4j-jwt Authentication Bypass](https://www.penligent.ai/hackinglabs/cve-2026-29000-the-pac4j-jwt-authentication-bypass-that-turns-encryption-into-a-false-sense-of-trust/), [Whitespace Flaw Re-Opens Critical JWT Algorithm Confusion Bypass (fast-jwt CVE-2026-34950)](https://securityonline.info/fast-jwt-authentication-bypass-cve-2026-34950-whitespace/), [Chai: Agentic Discovery of Cryptographic Misuse Vulnerabilities](https://arxiv.org/pdf/2606.26933) — accessed 2026-11-09. CVE numbers/CVSS scores sourced from secondary write-ups; confirm against NVD/vendor advisory before citing in a report.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: medium.com/@h4x0r_dz "Authentication Bypass & File Upload & Arbitrary File
> Overwrite" ($23k chain; reconstructed from cached mirror/snippets — treat specifics
> as approximate).

- **Read admin-panel JS for scoping claims before brute-forcing them.** A JWT `realm`
  (or equivalent scope) claim referenced in front-end JS for an admin UI, compared
  against the attacker's own lower-privileged realm value in their own token, is a
  direct hint of what claim to forge — don't guess claim values blind when the admin
  bundle names them.
- **"Client-side only" is a triage objection to disprove, not accept.** When a
  claim-forgery bypass renders the admin UI but the vendor downgrades severity by
  claiming "the backend API still enforces scope separately," go prove (or disprove)
  the bypass against the real backend API before accepting the downgrade.
- **When one endpoint keeps rejecting an otherwise-working bypass, change a different
  variable — not the one you're fixating on.** Here, continuing to vary the JWT payload
  stalled against a specific upload endpoint; switching to fuzzing the `Authorization`
  header's format/structure (case, spacing, scheme prefix, duplication) instead exposed
  a parsing inconsistency between edge/front-end and backend that let the forged token
  through. This mirrors the bypass-ladder principle: exhaust one variable family, then
  switch families (identity/state → header/parsing), rather than looping the same one.
- **Upload responses don't always reveal the true storage destination** — check proxy
  /traffic history for the real storage path (here, a CloudFront/S3-backed bucket) when
  the upload API response itself is silent on it.
- **Shared storage/CDN origins turn a "mere" overwrite into stored XSS.** If the same
  bucket/origin that serves user uploads also serves the main site's production JS/HTML,
  a same-name-collision overwrite becomes a path to injecting arbitrary JS into the live
  site — always check what else is served from the same origin before scoping impact.
