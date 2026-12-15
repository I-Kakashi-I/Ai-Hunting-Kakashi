# Shadow / Zombie API (OWASP API9 — Improper Inventory Management) — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
As an API evolves, old versions and internal/staging routes routinely stay reachable without
receiving the same security fixes as the current version — nobody tracks that they still exist.
The bug is rarely in one endpoint; it's in the **delta** between what an old version enforces and
what the current version enforces on the same operation (weaker auth, no rate-limit, laxer
validation, extra exposed fields). Distinct from `api-misconfig.md` (owns exploitation once a
spec/endpoint is in hand) and `subdomain-takeover.md` (owns host-level discovery) — this file
owns the version-inventory + behavioral-diff workflow itself.

Trigger conditions: versioned paths visible (`/v1/`, `/v2/`, `/api/2023-01-01/`) or
`Accept`/`X-API-Version` headers in play; a changelog/release-notes/deprecation notice
referencing removed behavior; a mobile APK/IPA hardcoding endpoints older than the current web
app; multiple discoverable OpenAPI/Swagger specs. Skip this class entirely for single-version
APIs with no version history — go straight to `api-misconfig.md`.

## Testing Checklist
1. Enumerate the full version surface:
   - Path-based: `/api/{v1,v2,v3,v4,beta,alpha,internal,legacy,old,2022-01-01,2023-01-01}/`
   - Header-based: `X-API-Version: 1`, `Accept: application/vnd.company.v1+json`
   - Subdomain-based: `api`, `api-v1`, `api-v2`, `apiv1`, `apiv2`, `legacy-api`, `old-api`,
     `internal-api`, `staging-api`
   - A `200`/`401`/`403` on an old-version path (anything but `404`/conn-refused) means it's
     still live — carry it forward even if it demands auth.
2. Pull every reachable spec, not just the linked one: `openapi.json`, `swagger.json`,
   `v1/swagger.json`, `v2/swagger.json`, `v3/api-docs`, `api-docs.json`,
   `swagger/v1/swagger.json`, `.well-known/openapi.json`. Also check the Wayback Machine — a
   deprecated spec often stays indexed after the live link is removed:
   `http://web.archive.org/cdx/search/cdx?url=$TARGET/*swagger*&output=json&collapse=urlkey`.
3. When 2+ specs resolve, diff endpoint inventories directly:
   `jq -r '.paths|keys[]' v1.json | sort > v1.txt` (repeat for v2) then
   `comm -23 v1.txt v2.txt` → paths in v1 only, candidates for "still live but forgotten."
   Confirm each diffed path is still reachable against the OLD base URL.
4. Behavioral diff between old and current for every operation present in BOTH versions —
   response-SHAPE differences are informational; security-relevant REGRESSIONS are the finding:
   - Auth strength: does old accept no token / expired token / lower-priv token that current
     rejects?
   - Rate limiting: burst both equally; missing 429 on old = never backported.
   - Input validation: send the same injection/oversized/malformed payload to both; old accepting
     what new rejects → chain into the underlying injection class (sqli.md, idor.md, etc.).
   - Field exposure: does old's response include fields (internal IDs, other users' data, PII)
     the current version has since redacted?
5. Hunt deprecated/internal routes never referenced by the current UI: grep JS bundles for
   `/internal/`, `/admin/`, `/debug/`, `/_internal/`, `/test/`, `/staging/` (reuse the JS-bundle
   grep muscle from `spa-api.md`); check `robots.txt`/`sitemap.xml` for disallowed API paths.
   Mobile-app (APK/IPA) endpoint inventories very often reference an older backend version than
   the live web app — treat every mobile-sourced endpoint as a version-diff candidate.

## Technique / Payload Library
```bash
for v in v1 v2 v3 v4 beta alpha internal legacy old 2022-01-01 2023-01-01 2024-01-01; do
  curl -s -o /dev/null -w "%{http_code} /api/$v/\n" "https://$TARGET/api/$v/"
done
curl -s -H "X-API-Version: 1" https://$TARGET/api/users
for sub in api api-v1 api-v2 apiv1 apiv2 legacy-api old-api internal-api staging-api; do
  curl -s -o /dev/null -w "%{http_code} $sub\n" "https://$sub.$TARGET/"
done
# Auth-strength diff
curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v1/users/me -w '\n%{http_code}\n'
curl -s -H "Authorization: Bearer $EXPIRED_TOKEN" https://$TARGET/api/v2/users/me -w '\n%{http_code}\n'
```

## Known False-Positive Patterns
- Version difference alone (cosmetic field rename, different response shape with no security
  delta) is Informational, not a finding.
- Confirm the old endpoint is not just an alias/proxy to the current implementation — send a
  payload that would behave DIFFERENTLY under old vs. new logic, don't just diff a version
  string in the body.
- A `200` serving a static "this API version is deprecated, use v2" message is not a finding —
  confirm the underlying operation still actually executes.

## Evidence Requirements
- Side-by-side request/response pair from both versions for the SAME operation, showing the
  security-relevant regression (auth accepted on old/rejected on new; 429 on new/none on old;
  extra fields in old's body).
- For auth-strength regressions: the exact token state (none/expired/wrong-role) used against
  both versions.

## Related Writeups
No direct shadow-API writeup matched in writeups/index.md at time of writing. Treat
`memory/targets/spa-api.md` and `memory/targets/api-misconfig.md` as the adjacent corpus —
version-diffing frequently surfaces the SAME auth-bypass/mass-assignment patterns documented
there, just on a path nobody is watching.

## Sources
- skills2/hunt-shadow-api/SKILL.md (OWASP API Top 10 2023 — API9, PortSwigger research, public
  research)
