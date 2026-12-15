# Subdomain Takeover — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-subdomain.md for the full playbook.

## Entry points to check
- [ ] Every subdomain from CT logs (`crt.sh`) cross-referenced against active DNS resolution
- [ ] CNAME records pointing to third-party services (Azure, Vercel, Zendesk, GitHub Pages, Fastly,
      S3 virtual-hosted buckets, Heroku, Shopify)
- [ ] Old marketing/campaign subdomains and acquired-product subdomains (often forgotten)
- [ ] SPF/DMARC TXT records referencing third-party mail/service providers that may be unclaimed
- [ ] NS records delegated to a cloud DNS zone that may no longer be provisioned

## Quick tests
- [ ] Resolve CNAME target and check provider-specific "not found"/"unclaimed" fingerprint page
- [ ] Attempt to register the dangling resource name on the provider (only on platforms where
      claiming is explicitly non-destructive and within program rules — confirm before any action)
- [ ] Check HTTP response AND the DNS resolution independently — some takeover candidates resolve
      but 404 at the HTTP layer only, others NXDOMAIN at DNS
- [ ] Cross-check against `can-i-take-over-xyz`-style fingerprint lists for the specific provider

## Red flags that mean "stop and go deep"
- [ ] CNAME resolves but the destination returns a provider "no such app/bucket/project" page
- [ ] NXDOMAIN on a CNAME target that's still referenced live by the parent zone
- [ ] Subdomain is referenced in OAuth `redirect_uri` allowlists or cookie-domain scope (take-over
      here chains directly to ATO — escalate priority)

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- CNAME points to a provider's generic landing/marketing page that looks like "unclaimed" but is
  actually just that provider's default root-domain response — verify provider-specific fingerprint
  precisely, don't pattern-match loosely
- Subdomain resolves to an IP (not CNAME) that used to belong to a cloud provider but is now
  reassigned and simply hosting an unrelated, active service — not a takeover candidate

## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/subdomain-takeover.md: (1) 'DNS-layer classification' table - NXDOMAIN candidates (Azure/Heroku family) vs HTTP-body candidates (CloudFront/Fastly/GHPages/Pantheon family) vs permissive-write-bucket candidates (S3 NoSuchKey+Key=) vs wildcard-CNAME candidates; (2) list of provider fingerprints with the exact strings to grep: 'Fastly error: unknown domain', 'There isn't a GitHub Pages site here', 'Unknown Site' (Pantheon), 'NoSuchKey/Key=' with specific missing key, CloudFront 'The request could not be satisfied', *.cloudapp.net/*.azurewebsites.net CNAME + NXDOMAIN; (3) escalation-chain checklist to run on every confirmed takeover: shared-cookie SSO, CORS wildcard, OAuth redirect_uri wildcard, XFO SAMEORIGIN, document.domain=apex setter grep on parent, URL-allowlist endpoints (image/preview/PDF fetch), G-Suite/Workspace mail verification; (4) Known-false-positive fingerprint-DB entries: provider error served behind CDN with live origin (returns provider body intermittently), CNAME to provider where the resource exists but 403/404 for other reasons; (5) reverse-IP apex-discovery step for sibling-brand assets; (6) wildcard-CNAME scan heuristic (scan 50 random labels under sub.target - if all return identical error body, probable wildcard-provider delegation).

## Checklist additions from writeups corpus -- 2026-11-05

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Add to memory/targets/subdomain-takeover.md: (1) 'DNS-layer classification' table - NXDOMAIN candidates (Azure/Heroku family) vs HTTP-body candidates (CloudFront/Fastly/GHPages/Pantheon family) vs permissive-write-bucket candidates (S3 NoSuchKey+Key=) vs wildcard-CNAME candidates; (2) list of provider fingerprints with the exact strings to grep: 'Fastly error: unknown domain', 'There isn't a GitHub Pages site here', 'Unknown Site' (Pantheon), 'NoSuchKey/Key=' with specific missing key, CloudFront 'The request could not be satisfied', *.cloudapp.net/*.azurewebsites.net CNAME + NXDOMAIN; (3) escalation-chain checklist to run on every confirmed takeover: shared-cookie SSO, CORS wildcard, OAuth redirect_uri wildcard, XFO SAMEORIGIN, document.domain=apex setter grep on parent, URL-allowlist endpoints (image/preview/PDF fetch), G-Suite/Workspace mail verification; (4) Known-false-positive fingerprint-DB entries: provider error served behind CDN with live origin (returns provider body intermittently), CNAME to provider where the resource exists but 403/404 for other reasons; (5) reverse-IP apex-discovery step for sibling-brand assets; (6) wildcard-CNAME scan heuristic (scan 50 random labels under sub.target - if all return identical error body, probable wildcard-provider delegation).

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- devanshbatham-awesome-bugbounty-writeups (part 1)

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham-awesome-bugbounty-writeups)

Add to memory/targets/subdomain-takeover.md: (1) 'DNS-layer classification' table - NXDOMAIN candidates (Azure/Heroku family) vs HTTP-body candidates (CloudFront/Fastly/GHPages/Pantheon family) vs permissive-write-bucket candidates (S3 NoSuchKey+Key=) vs wildcard-CNAME candidates; (2) list of provider fingerprints with the exact strings to grep: 'Fastly error: unknown domain', 'There isn't a GitHub Pages site here', 'Unknown Site' (Pantheon), 'NoSuchKey/Key=' with specific missing key, CloudFront 'The request could not be satisfied', *.cloudapp.net/*.azurewebsites.net CNAME + NXDOMAIN; (3) escalation-chain checklist to run on every confirmed takeover: shared-cookie SSO, CORS wildcard, OAuth redirect_uri wildcard, XFO SAMEORIGIN, document.domain=apex setter grep on parent, URL-allowlist endpoints (image/preview/PDF fetch), G-Suite/Workspace mail verification; (4) Known-false-positive fingerprint-DB entries: provider error served behind CDN with live origin (returns provider body intermittently), CNAME to provider where the resource exists but 403/404 for other reasons; (5) reverse-IP apex-discovery step for sibling-brand assets; (6) wildcard-CNAME scan heuristic (scan 50 random labels under sub.target - if all return identical error body, probable wildcard-provider delegation).

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Sources: skills2 `hunt-subdomain/SKILL.md`, `hunt-tls-network/SKILL.md` Phase 6.5.

### Crown-jewel targets (prioritize these subdomain classes)
- Preview/staging/dev subdomains abandoned post-launch (`new.`, `preview.`, `course.`, `delivery.`, `addons-preview.`)
- Subdomains referenced in OAuth `redirect_uri` allowlists or SSO endpoints — pay highest, see Chain 1
- Acquired/divested-brand subdomains (post-M&A DNS never cleaned up)
- Any CNAME to: `*.github.io`, `*.gitlab.io`, `*.fastly.net`, `*.herokudns.com`, `*.wordpress.com`, `*.uservoice.com`, `*.zendesk.com`, `*.s3.amazonaws.com`, `*.azurewebsites.net`, `*.netlify.app`, `*.vercel-dns.com`, `*.cloudapp.azure.com`

### Fingerprint strings (grep the HTTP body)
`"There isn't a GitHub Pages site here"` (GH Pages) · `"NoSuchBucket"` / `"The specified bucket does not exist"` (S3) · `"No such app"` (Heroku) · `"Sorry, this shop is currently unavailable"` (Shopify) · `"This UserVoice subdomain is available"` · `"Fastly error: unknown domain"` · `"404 Web Site not found"` (Azure App Service) · Vercel `DEPLOYMENT_NOT_FOUND`.

### Modern provider-specific claim flows (2022-2024 disclosed cases)
- **Azure DevOps `cloudapp.azure.com` regional-pool re-issue**: dangling Azure VM hostname → deploy a free-tier VM in the *same region* requesting the exact released hostname; Azure re-issues first-come-first-serve. Chains to 1-click ATO when `*.visualstudio.com` OAuth `reply_to` is wildcard-whitelisted (Binary Security, Nov 2022).
- **Zendesk help-desk takeover → email interception → ATO**: `dig CNAME` returns an unregistered `*.zendesk.com` host → register free Zendesk trial → add that subdomain → enable host-mapping → configure email forwarding → intercept password-reset / support emails sent to `support@target.com` (0xprial writeup, 2023).
- **Vercel deleted-project takeover**: subdomain returns `DEPLOYMENT_NOT_FOUND` → create a free Vercel project → Settings → Domains → add the dangling hostname; Vercel auto-verifies the existing CNAME and issues TLS with NO out-of-band ownership proof required (Sifchain, 2022, web3-phishing Critical).

### The 5 chains to test on every confirmed takeover before filing severity
Standalone takeover is Low/Informational on mature programs. Run all five; file at the highest that applies:
1. **OAuth `redirect_uri` allowlist** contains the claimed host → claim it, host an OAuth callback receiver, send victim a pre-consented `/oauth/authorize?redirect_uri=https://claimed-host/cb` link → auth code lands on attacker infra → 1-click ATO for every re-authenticating user. **Critical.**
2. **Parent-domain cookies** (`Set-Cookie: ...; Domain=.target.com`) → plant a session-fixation cookie from the claimed host targeting the parent app. **High.**
3. **CSP `script-src`** allowlists the claimed host → host attacker JS there; every page load executes it same-origin = persistent stored-XSS-equivalent. **Critical.**
4. **CORS `Access-Control-Allow-Origin`** regex/suffix-matches the claimed host → `fetch(..., {credentials:'include'})` from attacker page on claimed host reads authenticated API responses. **High.**
5. **Email DNS** (DKIM selector / SPF include) resolves to the claimed/dangling host → publish your own DKIM/SPF there → spoofed `From: @target.com` mail passes auth checks. **High.**

If none apply: file Low/Informational only — do not inflate to Critical without demonstrating one of the five.

### Validation gate (do this before claiming anything)
1. Confirm the resource is genuinely unregistered (provider error string alone is necessary, not sufficient).
2. Register/claim it yourself, serve a unique canary (random string, your handle + timestamp) at a throwaway path.
3. Screenshot the canary served over valid TLS on the victim subdomain.
4. Tear down immediately after proof — never leave attacker content live on the target's domain.

### False-positive reinforcement
- `testssl`/manual TLS checks are a *different* skill (`tls-network.md`) — don't conflate "weak cipher offered" with takeover.
- A CDN-fronted provider error that appears only intermittently (origin sometimes live) is not a takeover — confirm the fingerprint is stable across 3+ requests at different times.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: medium.com/@AmmarxLe0x "How I Found a Subdomain Takeover | Bug bounty"
> (recovered via proxy fallback, full content).

- **Mass recon is only the collection step; the actual find comes from a human
  visually skimming screenshots for anomalies.** Pipeline: `subfinder` (recursive) +
  `assetfinder` → merge/dedupe → `httpx` liveness filter → `httpx` built-in screenshot
  mode across every live subdomain in one pass. The takeover itself was spotted by
  scrolling through the screenshot batch and recognizing the distinctive "unclaimed AWS
  S3 bucket" error page — not from a scanner alert or grep match. Don't skip manual
  screenshot review on large-scope targets.
- **Train your eye on common cloud-provider "not found" pages** (S3, Azure Blob, GitHub
  Pages, Heroku, etc.) — they're a recognizable visual fingerprint worth memorizing for
  triaging screenshot batches at scale.
- **Cross-check against `can-i-take-over-xyz`** (or an equivalent current fingerprint
  list) before investing time in exploitation — it tells you which dangling-service
  patterns are actually registerable/claimable right now.
- **Confirmation is cheap for cloud-storage takeovers:** a free-tier account on the
  relevant cloud provider plus an attempt to claim the exact bucket/resource name
  referenced by the dangling CNAME is often all that's needed to prove the primitive.
