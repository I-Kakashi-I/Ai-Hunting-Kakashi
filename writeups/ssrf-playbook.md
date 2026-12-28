# SSRF hunting playbook

Source: NahamSec, "I Made Over $500K Finding SSRF Bugs" (https://www.youtube.com/watch?v=VafuT3TivvA), summarized 2026-12-28.
Authorized testing only: own accounts/targets/lab, stop at first confirmation.

## Core idea
Make the server request a URL you choose, reaching internal services,
cloud metadata, or admin surfaces that are not reachable from outside.

## Where to look
- Features that fetch a URL: image/avatar import from URL, webhooks,
  PDF generation, link previews, RSS/feed import, integrations, SSO/OIDC
  discovery, XML/SVG/JSON schema $ref resolution
- Parameters named url, callback, redirect, image, fetch, feed, import,
  webhook, endpoint, host
- File handling that accepts remote files

## Proof ladder (stop at first confirmation)
1. Out-of-band callback (Burp Collaborator) proves the server fetches:
   blind SSRF
2. Internal reachability: localhost ports, private ranges
3. Cloud metadata: 169.254.169.254 (IMDSv1), metadata.google.internal,
   with required headers where applicable
4. Impact: credentials, internal service data, or admin action

## Filter bypasses
- IP encodings: decimal, hex, octal, IPv6 forms, 0.0.0.0
- DNS rebinding: resolve public first, private second
- Redirects: allowed external URL redirects to internal; check whether
  the fetcher re-validates after redirect
- URL parser differentials: validator and fetcher disagree on userinfo,
  fragments, backslashes, @, or scheme
- Alternate schemes where supported: file, gopher, dict (impact varies)

## False-positive traps
- Callback from your own browser, not the server: check source IP/UA
- Fetch happens but response and timing give no internal reach: report
  at the level actually demonstrated
- Documented webhook/import behaviour to public URLs is a feature;
  the bug is reaching non-public targets or bypassing the allowlist

## Chain opportunities
- Metadata credentials -> cloud account access
- Internal admin/API -> cross-tenant data or privilege escalation
- SSRF into a service that trusts localhost -> auth bypass

## Apply to
Programs with webhooks, imports, integrations, or URL fetchers.
DevOps background helps: know what metadata and internal services
look like before you knock.
