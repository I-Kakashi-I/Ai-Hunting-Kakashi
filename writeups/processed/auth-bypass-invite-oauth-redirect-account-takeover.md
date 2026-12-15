# The Invite Nobody Approved: Turning a Low-Severity Bug into Account Takeover

- source: `medium`
- date: 2026-11-29

**source:** medium
**date:** 2026-11-29
**url:** https://medium.com/@arshiashokoufezamir/the-invite-nobody-approved-turning-a-low-severity-bug-into-account-takeover-b8365d6b0fc8
**entry point:** game-commerce platform business dashboard — team invite flow plus login-project OAuth redirect URL configuration (co-discovered with Shervin Sadri Fakhr)
**precondition:** attacker holds an account on the platform; victim is any registered user
**trust boundary:** project membership (invite) and OAuth `redirect_uri` trust
**bypass:** invites add users instantly with no acceptance step; login projects accept any callback URL with no validation at save time. Combine them: invite the victim into the attacker project, then craft a first-party OAuth login link with `redirect_url=https://attacker.com`.
**proof method:** created a login project with an attacker-controlled callback (accepted without complaint); crafted an OAuth login URL on the platform's own login domain; the victim's OAuth login sends their JWT to the attacker server. Full account takeover via one click; rated High severity.
**fp trap:** each bug alone looks low/informative — the chain is the finding. Do not dismiss invite/membership state changes; revisit them against other features.
**chain opportunity:** unvalidated `redirect_uri` at configuration time + silent membership changes -> token theft; test redirect validation at save time, not just use time, in any OAuth/OIDC integration
**tags:** auth-bypass, oauth, medium

---
