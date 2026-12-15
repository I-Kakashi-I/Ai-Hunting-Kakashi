# Clickjacking (UI Redressing) — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

Clickjacking loads a target page inside a transparent/decoy iframe on a malicious site.
The victim sees the attacker's UI but clicks the hidden target UI beneath it. No
JavaScript on the TARGET is required — the browser does all the work. Highest-value
targets: login/auth pages, money transfer/checkout/"confirm payment", account settings
(email/password change, 2FA disable), OAuth "Authorize app" confirmation dialogs, admin
actions (delete, promote, change role).

## Testing Checklist

1. **Header screening (candidate, not a finding)**:
   `curl -sI https://target/account/transfer | grep -iE 'x-frame-options|content-security-policy'`
   — if BOTH `X-Frame-Options` and CSP `frame-ancestors` are absent, it's a candidate.
2. **Build a real PoC and load it in an actual browser** — header absence alone proves
   nothing:
   ```html
   <h1>Win a prize — click below</h1>
   <iframe src="https://target.example/account/transfer"
           style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
   ```
3. Confirm the page actually RENDERS inside the iframe (no framebusting JS — e.g.
   `if(top!==self)` breakout).
4. Confirm the session SURVIVES the cross-site frame context. `SameSite=Lax`/`Strict`
   session cookies (the modern default) are NOT sent on a cross-site framed request — if
   the sensitive cookie carries that attribute, the clickjack is dead on arrival even with
   missing headers. Verify the victim's authenticated state is actually present inside the
   frame before going further.
5. Confirm the target is a genuine state-changing action, not a read-only page.

## Technique / Payload Library

- Transparent-overlay iframe (above) is the baseline PoC.
- Multi-step clickjacking: chain several transparent iframes/decoy buttons to walk the
  victim through a multi-click flow (e.g. confirm → amount → submit) while they believe
  they're playing a game or closing a popup.
- Drag-and-drop clickjacking: trick the victim into dragging content OUT of a framed
  textarea/field into an attacker-controlled area to exfiltrate it (useful against any
  framable AJAX response that renders sensitive data as selectable text).
- Pair with XSS: a framed page vulnerable to reflected/DOM XSS lets the clickjack
  deliver the XSS payload via a crafted URL baked into the iframe `src`.

## Known False-Positive Patterns

- Public, read-only marketing/home pages lacking frame protection: low/informational,
  no sensitive action to redress.
- APIs and non-HTML endpoints (JSON, images): not clickjacking targets at all.
- **Header-absence alone is never a finding.** `SameSite` cookies, framebusting JS, or no
  actual sensitive action behind the frame can each independently kill exploitability —
  Step 2 (real-browser proof) is mandatory, not optional polish.

## Evidence Requirements

1. The target page rendered inside an attacker-controlled iframe, in a real browser.
2. A sensitive state-changing action reached by a framed click while authenticated
   (cookies demonstrably survive the cross-site context).
3. A screenshot or recording of the working overlay attack.
Reporting missing headers with no working frame PoC is a documentation note, not a
vulnerability — don't submit it as one.

## Related Writeups

Rich corpus under `writeups/processed/clickjacking-ui-redressing-attack-*.md` —
notable patterns to mine before testing a new target:
- `...clickjacking-on-google-myaccount-worth-7500.md` — account-settings page framing.
- `...facebook-clickjacking-how-we-put-a-new-dress-o.md` and `...how-i-accidentally-found-clickjacking-in-faceb.md` — UI redressing on a major platform, two independent discoveries.
- `...redressing-instagram-leaking-application-token.md` — clickjacking chained to TOKEN LEAK, not just a misclick — drag-and-drop exfil pattern.
- `...bypass-csrf-with-clickjacking-on-google-org.md` and `cross-site-request-forgery-csrf-bypass-csrf-with-clickjacking-worth-1250.md` — clickjacking used specifically to defeat a CSRF-token requirement (the click itself submits the real form, token included, from the real origin).
- `...reflected-dom-xss-and-clickjacking.md` and `...steam-fire-and-paste-a-story-of-uxss-via-dom-x.md` — clickjacking chained with XSS/UXSS for a bigger combined severity.
- `...telegram-web-client-clickjacking-vulnerability.md`, `...whatsapp-clickjacking-vulnerability.md`, `...google-apis-clickjacking-worth-1337.md`, `...firefox-find-my-device-clickjacking.md`, `...microsoft-yammer-clickjacking-exploiting-html5.md` — cross-vendor pattern library, useful for payload/overlay ideas across different frameworks.

## Sources

- `skills2/skills2/hunt-clickjacking/SKILL.md`
- writeups/processed/clickjacking-ui-redressing-attack-*.md (full set, 2026-11-05 ingest)
