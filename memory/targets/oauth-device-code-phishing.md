# OAuth Device Code Phishing — vuln-class knowledge base

> Distilled 2026-11-09 from live web research (trending-techniques sweep). Reference material
> only — NOT a confirmed finding. Promote any specific instance through the normal
> Exploitability Gate (AGENTS.md §10) before reporting.
>
> This is primarily a SOCIAL-ENGINEERING + protocol-abuse class (relevant to phishing-simulation/
> red-team engagements and to assessing whether a target's OAuth implementation/tenant policy
> permits it), not a classic server-side bug to hunt for on a bug-bounty program — flagged here
> because of its scale in 2025-2026 and because PROGRAM-SIDE MISCONFIGURATION (device-flow not
> disabled when it should be) is a legitimate, reportable finding on OAuth-provider programs.
> Sibling of `memory/targets/oauth.md` and `memory/targets/credential-attacks.md`.

## Attacker Model

OAuth 2.0 Device Authorization Grant ("device code flow") exists for input-constrained devices
(smart TVs, CLI tools) that can't run a browser: the device displays a short code + URL, the user
visits the URL on ANY browser and approves, and the device polls for a token. The attack abuses
the fact that the flow is designed to work across two different devices/sessions by nature — the
attacker initiates a genuine device-code request against a REAL identity provider (e.g. Microsoft
login.microsoftonline.com), gets a real, valid user_code, and then phishes the VICTIM into
visiting the real Microsoft page and entering that code (via a fake Teams meeting invite, a fake
"your session expired, re-authenticate" prompt, etc.). The victim completes a 100% legitimate
login + MFA on the REAL provider page — and the ATTACKER's polling device receives the resulting
tokens. No credential phishing page, no MFA bypass exploit — the victim never even sees anything
unusual. Commoditized as phishing-as-a-service (EvilTokens kit) with a reported 37.5x surge in
campaign volume by April 2026.

## Testing Checklist (program/tenant misconfiguration angle, in scope for a bug bounty/pentest)

1. Determine whether the target tenant/IdP has device-code flow enabled at all, and whether it's
   restricted to specific trusted apps/scopes or globally available to any registered app.
2. Check whether a Conditional-Access-style policy exists to block or restrict device-code flow
   tenant-wide — Microsoft shipped a managed Conditional Access policy for exactly this in 2025;
   confirm it's actually applied, not merely available.
3. Check whether device-code-issued tokens are scoped down vs interactively-issued tokens (same
   scope breadth = same blast radius as a normal phished token; no mitigation from the flow type).
4. Check session/token lifetime and whether a device-code-originated session is flagged/logged
   distinctly from a normal interactive sign-in (detection capability, not prevention — but a
   finding if a client explicitly requires this for compliance and doesn't have it).
5. If testing an OAuth PROVIDER/IdP itself (not a downstream app): does the user-code approval
   page show ANY context about what app/device is requesting the code, or just a bare "approve?"
   with no origin/device-name signal the user could use to detect a phishing attempt?
6. Check rate limiting / anomaly detection on device-code issuance itself — can a single client
   ID generate thousands of outstanding device codes per hour with no throttling (infrastructure
   for the attack, even if you can't demonstrate full social-engineering completion in scope)?

## Technique / Payload Library (attacker flow, for understanding detection/defense — do not
execute against a live target without explicit authorization and a defined phishing-simulation
engagement)

```
1. Attacker calls the real IdP's device authorization endpoint with a legitimate/registered
   client_id and desired scope (e.g. Microsoft Graph mail.read, offline_access).
2. IdP returns {device_code, user_code, verification_uri, expires_in, interval}.
3. Attacker crafts a lure embedding verification_uri + user_code -- commonly a fake Teams meeting
   invite (Storm-2372, 2025) or an "AI-enabled" personalized lure (Microsoft, April 2026).
4. Victim opens the REAL verification_uri (genuine provider domain -- no spoofed domain needed),
   enters the user_code, authenticates normally including MFA.
5. Attacker's device, polling the token endpoint with device_code at the given interval, receives
   the resulting access_token/refresh_token once the victim approves -- attacker now holds a
   fully valid, MFA-satisfied session for the victim.
```

## Known False-Positive Patterns

- "Device code flow exists" alone is not a finding — it's a standard, spec-compliant OAuth grant
  type; the finding is the ABSENCE of tenant-level restriction/blocking policy where the client
  has a stated security requirement against it, or the absence of any anomaly signal.
- A successful SIMULATED phish (your own test account approving your own test device code) proves
  the mechanism works as documented — it is not itself a vulnerability unless you're specifically
  assessing whether the provider's UI gives the victim enough context to detect the attempt, or
  whether a policy that should block the flow fails to.

## Evidence Requirements

- For a program/tenant misconfiguration finding: documented absence of an available blocking
  Conditional-Access-equivalent policy, or a demonstrated successful device-code token issuance
  under conditions the target's stated policy/compliance requirement says should be blocked.
- For a phishing-simulation engagement: explicit written authorization scope covering the social-
  engineering component, plus the full token-issuance chain captured as evidence.

## Sources

- [OAuth Device Code Phishing Hits 340+ Microsoft 365 Organizations (Cloud Security Alliance)](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/03/CSA_research_note_oauth-device-code-phishing-M365-20260325-csa-styled.pdf) — accessed 2026-11-09.
- [OAuth Device Code Phishing: 37x Surge in Enterprise ATO (CSA)](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/04/CSA_research_note_oauth-device-code-phishing-surge_20260405-csa-styled.pdf) — accessed 2026-11-09, Push Security figure: 37.5x increase in device-code phishing pages by April 2026, tied to the EvilTokens phishing-as-a-service kit.
- [Inside an AI-enabled device code phishing campaign (Microsoft Security Blog, April 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/) — accessed 2026-11-09.
- [Device Code Phishing: Turning a Convenience Feature Into an MFA Bypass (Trend Micro)](https://www.trendmicro.com/en_us/research/26/g/device-code-phishing.html) — accessed 2026-11-09.
- [We Need to Talk About Device Code Phishing (Huntress)](https://www.huntress.com/blog/tradecraft-tuesday-device-code-phishing-explained) — accessed 2026-11-09, EvilTokens-driven surge starting March 2, 2026, 344 orgs across 5 countries in one campaign; notes Microsoft's 2025 Conditional Access blocking policy can interfere with Device Registration Service if not planned around.
- [Consent Phishing: How OAuth Attacks Bypass MFA and Traditional Security Controls (Obsidian)](https://www.obsidiansecurity.com/blog/consent-phishing-how-oauth-attacks-bypass-mfa-and-traditional-security-controls) — accessed 2026-11-09, broader OAuth-consent-phishing context.
- Earlier state-actor precedent: Microsoft documented Storm-2372 using Teams-meeting-invite lures for device-code phishing starting February 2025 (per the above CSA/Trend Micro sources).

Cross-refs: `memory/targets/oauth.md`, `memory/targets/credential-attacks.md`, `memory/targets/account-takeover.md`, `memory/targets/okta-attack.md`, `memory/targets/m365-entra.md`.
