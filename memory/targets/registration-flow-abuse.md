# Registration / Sign-up Flow Abuse — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
The registration endpoint is tested far less rigorously than login by most dev teams because
it "just creates a row". That makes it one of the highest-yield low-effort surfaces: identity
collision, verification-gate skip, DoS, and injection all cluster here.

## Testing Checklist
- [ ] Register with an email that already exists but different case (`Abc@gmail.com` vs `abc@gmail.com`) and a different password — check for silent account takeover/overwrite
- [ ] Re-register the SAME email+different-password twice; confirm which password ends up winning
- [ ] Submit an oversized string in username/password fields — check for 500 (unhandled length validation, possible DoS)
- [ ] Automate registration with Burp Intruder adding `$$` markers to the email param, sweep a wordlist of victim-shaped emails, filter on 200 (no-rate-limit confirmation)
- [ ] Test XSS payloads in username/email fields (stored, since these often render in admin panels, welcome emails, or profile pages)
- [ ] Response/status-code manipulation on the email-verification step: flip `false`->`true`, `403`->`200` in the response body/status via Burp match-and-replace to see if the CLIENT enforces verified status rather than the server
- [ ] Check whether disposable/temp-mail domains are accepted (policy weakness, not usually a standalone finding but relevant for ATO/abuse chains)
- [ ] Check whether the form is served over plain HTTP (credential exposure)
- [ ] Test password == username and password == email acceptance (weak-policy, low severity alone)
- [ ] Path/username-squatting: register a username matching a reserved app route (`index.php`, `login.php`, `signup.php`) and check if `/username` profile routing then shadows or takes over that path

## Technique / Payload Library
Duplicate-registration overwrite:
```
1. Register abc@gmail.com / passwordA
2. Logout
3. Register abc@gmail.com (or Abc@gmail.com) / passwordB  -> succeeds?
4. Login with abc@gmail.com / passwordB -> does this now work, and did it invalidate passwordA?
```
No-rate-limit mass account creation (Burp Intruder):
```
POST /signup   email=$$victim+{n}@example.com$$   -> sweep, filter mc=200
```
Email-verification bypass via response tampering:
```
Burp match-and-replace: response body "false" -> "true", OR status 403 -> 200
```

## Known False-Positive Patterns
- Duplicate-email registration that fails cleanly server-side with a clear "email taken"
  error is NOT a finding — the pattern only matters when the SECOND registration silently
  succeeds and changes the first account's credentials.

## Evidence Requirements
Full before/after account-state proof for identity-collision bugs (original account can no
longer log in with its original password, or attacker-chosen password now works); raw
request/response for verification-bypass claims showing the server, not just the client,
treats the account as verified afterward.

## Related Writeups
- See `account-takeover.md` for registration-adjacent ATO chains (duplicate-email,
  email-case confusion); see `rate-limiting.md` for the no-rate-limit-on-signup technique
  in full.

## Sources
skills2: `register vulnerability/register.md`.
