# TLS/SSL & DNS Misconfiguration — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

Most findings in this class are Info/Low and routinely rejected as "best-practice" noise by
triage. Before testing, ask: (1) is there a real victim and a real action — "missing HSTS" is
not a vulnerability, a demonstrated session-cookie capture from a victim you MitM'd is; (2) does
the program accept it at all — many explicitly list missing SPF/DMARC, missing security headers,
weak-cipher-without-exploit, and CAA as out of scope. Read scope first; quote the in-scope line
in the report.

**What actually pays, in order:** dangling-CNAME/A subdomain takeover (see `subdomain-takeover.md`
for full depth) > spoofable DMARC proven by delivered-to-inbox email > DNS AXFR returning
internal hosts > mTLS/client-cert bypass reaching authenticated functionality > exploited TLS
weakness with a working decrypt/MitM PoC (rare against a patched 2024-2026 stack).

**What does NOT pay standalone:** missing CAA, missing HSTS with no MitM PoC, missing security
headers alone, weak-cipher *support* without an exploit, self-signed cert on non-prod, TLS
1.0/1.1 *enabled* without a downgrade victim.

## Testing Checklist

1. TLS/cipher audit (`testssl.sh --fast`, `sslyze`) — note offered-vs-exploitable distinction.
2. HSTS presence on main domain + all auth-adjacent subdomains (`login`, `auth`, `api`, `account`,
   `pay`, `www`); HTTP→HTTPS redirect; HSTS preload status.
3. DNS zone transfer (AXFR) against every nameserver.
4. Email security: SPF record, DMARC record + policy, DKIM selector enumeration.
5. Security headers audit (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
   Permissions-Policy).
6. Certificate Transparency subdomain discovery (crt.sh) — diff against known subdomain list,
   flag CNAMEs with no live origin for dangling-takeover follow-up.
7. CAA record check — recon value only (which CA the org uses), never report standalone.
8. mTLS bypass attempts on any client-cert-gated endpoint.

## Technique / Payload Library

**Weak-cipher/legacy-protocol reality check — don't over-claim:**
- SWEET32 (CVE-2016-2183): needs hours of same-key traffic + on-path position — essentially
  un-demonstrable in bug bounty. Report support only, expect Low/Info.
- POODLE (CVE-2014-3566): needs SSLv3 actually enabled — confirm with `testssl.sh --poodle`;
  modern OpenSSL 3.x has no `-ssl3` flag. If SSLv3 won't negotiate, there is no POODLE.
- FREAK/DROWN: require export-grade RSA / a shared SSLv2 endpoint respectively — prove the
  precondition is present (scan the cert's full SAN list), don't assume it.
- Heartbleed (CVE-2014-0160): if genuinely unpatched OpenSSL 1.0.1 leaking memory, that IS
  High/Critical with a real PoC (dump containing keys/cookies) — verify with
  `testssl.sh --heartbleed`.

**AXFR zone transfer:**
```bash
for NS in $(dig NS $TARGET +short); do dig AXFR $TARGET @$NS | grep -v "^;"; done
```

**SPF/DMARC/DKIM evaluation (capture into a variable, never pipe `dig|wc -c`):**
```bash
SPF=$(dig +short TXT $TARGET | tr -d '"' | grep -i "v=spf1")
DMARC=$(dig +short TXT _dmarc.$TARGET | tr -d '"' | grep -i "v=DMARC1")
echo "$SPF" | grep -Eq '[+ ]all($|[^-~?])' && echo "SPF passes all senders (+all) -- critical"
[ -z "$DMARC" ] && echo "no DMARC published" || echo "$DMARC" | grep -oiE 'p=[a-z]+'
```
**Spoofability is a RECEIVER decision, not a record-reading exercise.** `p=none`/absent DMARC
does not by itself prove spoofing succeeds — the receiving provider (Gmail, M365) may still junk
it via SPF/heuristics/ARC. The only proof that survives triage is a message actually delivered to
a real inbox:
```bash
swaks --to your-tester@gmail.com --from "CEO <ceo@$TARGET>" \
      --header "Subject: [TEST] DMARC spoof PoC" --body "Authorized test" \
      --server <smtp-relay-you-control>
```
Confirmation gate: message in **Inbox** (not Spam), `Authentication-Results:` header shows
`dmarc=none|fail` AND delivered (not bounced), visible `From:` shows `@target.com`. Severity
Medium at best, often out of scope entirely.

**mTLS bypass via trusted-header injection** (edge terminates mTLS, forwards verdict as a header
the backend trusts — test if client-supplied copies are stripped):
```bash
for combo in "X-SSL-Client-Verify: SUCCESS|X-SSL-Client-S-DN: CN=admin" \
             "ssl-client-verify: SUCCESS|ssl-client-subject-dn: CN=admin" \
             "X-Forwarded-Client-Cert: By=spiffe://x;Hash=0;Subject=\"CN=admin\""; do
  H1="${combo%%|*}"; H2="${combo##*|}"
  curl -sk "https://$TARGET/internal/api" -H "$H1" -H "$H2" -w "%{http_code}\n"
done
```
Validation: a `200` on the spoofed call must reach *authenticated-only* functionality — confirm
by comparing against the unauthenticated baseline (both 200 = never protected, no finding).

## Known False-Positive Patterns

- **Missing CAA is never a reportable finding standalone.** Absence does not let any attacker
  obtain a certificate — DCV is still required, and that requires already controlling the domain/
  DNS/web root. CAA enforcement is CA-side, not attacker-facing. Mention in recon notes only.
- Missing HSTS without a working downgrade-capture PoC = Info, do not file.
- Weak-cipher *support* flagged by a scanner without a decrypt PoC = Info/Low, usually OOS.
- `dig`-only evidence for any email-auth claim ("DMARC is p=none therefore spoofable") = Info;
  only a delivered-to-inbox message is proof.

## Evidence Requirements

Each finding ships only with the proof type the Chain Table below requires — never raw `dig`/
header output alone. Subdomain takeover: registered + canary served + screenshot (full method in
`subdomain-takeover.md`). mTLS bypass: Burp request/response pair showing privileged data/action.
AXFR: full transcript with internal hostnames/IPs. DMARC spoof: swaks mail delivered to Inbox +
raw headers. HSTS: working downgrade PoC capturing a victim cookie over plaintext.

**Severity ceiling (conservative):** dangling-CNAME takeover claimed = High (Critical at OAuth/
SSO or shared session cookie); mTLS bypass to authed functionality = High; AXFR internal hosts =
Medium; DMARC spoof delivered-to-inbox = Medium (verify scope first); HSTS missing w/ downgrade
PoC = Low-Medium, without PoC = Info; weak cipher support w/o decrypt PoC = Info-Low; missing
headers/CAA alone = Info, usually do not file.

**Pre-submission scope gate:** confirm the program does not list email-auth, missing-headers,
weak-TLS-without-exploit, or CAA as out of scope before filing any item in this class.

## Related Writeups

No dedicated TLS/DNS-misconfig writeup found in the current corpus beyond subdomain-takeover
overlap — see `subdomain-takeover.md` Related Writeups for the dangling-CNAME chain examples.

## Sources

skills2 `hunt-tls-network/SKILL.md`.
