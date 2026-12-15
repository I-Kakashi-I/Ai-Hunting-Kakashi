# Rate-Limit Bypass — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
Any endpoint that gates a sensitive action by request count (login attempts, OTP sends, 2FA
codes, password-reset requests, signup) is a candidate. The limiter almost always keys off
one of: source IP, a header claiming to be the source IP, session/cookie, or a client-supplied
counter — and attackers control more of these than developers assume.

## Testing Checklist
- [ ] Identify what the limiter actually keys on: remove cookies, rotate session, rotate IP-claiming headers, one variable at a time
- [ ] Null-byte / control-char suffix on the identifying field (email) — some limiters bucket on exact string match
- [ ] Rotate session/cookie one request before the limit trips (e.g. swap on request 14 of 15)
- [ ] Array/JSON-pollute the target identifier field to batch multiple victims per request (see idor.md bracket/array technique)
- [ ] Test the underlying API endpoint directly if a CAPTCHA/rate-limit is only wired into the web FORM, not the API route

## Technique / Payload Library
IP-claim header rotation (send a different fake IP on every request in the loop):
```
X-Forwarded, X-Forwarded-For, X-Forwarded-Host, X-Client-IP, X-Remote-IP, X-Remote-Addr,
X-Host, X-Originating-IP
```
```bash
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" -H "X-Real-IP: 10.0.0.$i" \
    -d '{"email":"victim+'"$i"'@example.com"}' -o /dev/null -w "%{http_code}\n"
done
```
Double-header trick (send the SAME header name twice — some stacks parse only the first,
others only the last, WAF counts differently than origin):
```
X-Forwarded-For: <attacker IP>
X-Forwarded-For: <spoofed IP>
```
Null-char / encoding suffix on the bucketing identifier:
```
abc@xyz.com      -> blocked after N attempts
abc@xyz.com%00   -> fresh bucket
```
also try: `%0d%0a`, `%09`, `%0C`, `%20`, `%0` suffixes.
Session-swap mid-burst: if the limit is "15 requests then block", swap the session cookie on
request 14 — some limiters reset the counter per new session rather than per account/IP.

## Known False-Positive Patterns
- Rate limit that is bypassed for a LOW-value action (e.g. a public search endpoint) — only
  reportable when the gated action itself is sensitive (OTP, login, password reset, signup,
  payment retry).

## Evidence Requirements
A burst of N requests past the documented/observed limit, with the limiter's own 429/blocked
response captured first as baseline, then the bypassed successful responses.

## Related Writeups
- `2fa-related-issues-2fa-bypass-via-logical-rate-limiting-bypass` (#7, devanshbatham) — OTP-brute-force rate-limit bypass chained directly into full 2FA bypass; always check whether a rate-limit bypass on an OTP/code field converts into a brute-forceable code space.

## Sources
skills2: `Rate limit/bypass rate limit.md`, `hunt-business-logic/SKILL.md` (rate-limit-bypass-via-header-rotation section).
