# 403/401 Access-Control Bypass Ladder — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.
>
> This is the HTTP-layer bypass ladder for a path/resource that returns 401/403. Run this
> BEFORE concluding a surface is protected, and especially before closing out an IDOR/BOLA
> probe that got a 403 on the "obvious" verb (see idor.md, api-authorization.md).

## Attacker Model
A reverse proxy / WAF / auth middleware sits in front of the real app and makes a
path/host/IP-based decision that the backend then trusts or re-derives inconsistently.
Any mismatch between what the edge checks and what the origin checks is the bypass.

## Testing Checklist
- [ ] Baseline the 403/401 exactly (status, body, headers) before trying anything
- [ ] Sweep the IP/location spoofing header list (below) one at a time, each with value `127.0.0.1`
- [ ] Sweep the path-mutation payload list (below) appended/prepended to the blocked path
- [ ] Try case variants of the path segments
- [ ] Try method override (`X-HTTP-Method-Override`, `X-HTTP-Method`, `_method=`) alongside a different verb
- [ ] Check Wayback Machine / `waybackurls` for the same path captured before the protection was added
- [ ] Fuzz with `dirsearch`/`ffuf` for sibling paths that might not be behind the same rule

## Technique / Payload Library
IP/location spoofing headers (send each individually with value `127.0.0.1`, then try pairs):
```
X-Forwarded-For, X-Forwarded-For-Original, X-Forward-For, X-Forwarded-By, X-Forwarded-Host,
X-Forwarded-Port, X-Forwarded-Scheme, X-Forwarded-Server, X-Forwarded, X-Forwarder-For,
X-Client-IP, X-Custom-IP-Authorization, X-Real-Ip, X-Remote-Addr, X-Remote-IP, X-True-IP,
X-Originating-IP, X-Host, X-Http-Host-Override, X-Original-Url, X-Rewrite-Url,
X-Http-Destinationurl, X-Proxy-Url, Client-IP, Base-Url, Http-Url, Proxy-Host, Proxy-Url,
Real-Ip, Redirect, Referer, Referrer, Refferer, Request-Uri, Uri, Url
```
Path-mutation payloads (append/prepend/splice into the blocked path — small sample of the
full list, see skills2 `403 Bypass/403-bypass.md` for ~250 variants):
```
/..;/            /%2e%2e/         /%252e%252e%252f/   ;/            ..;/
/./              //              ///..               /../..//      %2f%2f
?                #               .json               .html         /x/../
```
Tools: `bypass-403` (iamj0ker), `403-bypass.py` (channyein1337), `B1pass3r` (nico989),
`4-ZERO-3` (Dheerajmadhukar).
Confirmed pattern from skills2 raw tips: Shodan-dork a target, fuzz, hit 403 on `/config` dir,
then fuzz `/config/FUZZ` directly — the directory-level block doesn't propagate to files inside
it; the same shape reproduced on a second unrelated asset.

## Known False-Positive Patterns
- A header-spoofed bypass that returns 200 but with a GENERIC/public page, not the actually
  restricted content — confirm the restricted content is present, not just a status change.

## Evidence Requirements
Baseline 403/401 response + the exact header/path mutation that flips it to 200 + proof the
200 response contains the actually-restricted content.

## Related Writeups
- `cross-site-scripting-xss-xss-403-forbidden-bypass` (#399, devanshbatham) and `...-on-403-forbidden-bypass-akamai-waf` (#431) — 403-bypass chained directly into XSS delivery; always re-test the payload you were trying to deliver once the 403 falls, don't stop at "got past the WAF".

## Sources
skills2: `403 Bypass/403-bypass.md`, `hunt-business-logic/SKILL.md` (auth-on-internal-pages bypass table).
