# Server Stack / Infra-Service Misconfiguration — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

Covers: Apache HTTPD, nginx, IIS, Tomcat, CGI/Perl legacy gateways, Adobe ColdFusion, Grafana,
Kibana/Elasticsearch, Swagger/OpenAPI docs exposure.

## Attacker Model / Fingerprinting

- **Apache**: `Server: Apache/2.4.x` header, 404 footer `Apache/2.4.x (Ubuntu) Server at`,
  `/server-status` ("Apache Server Status"), `/server-info` ("Apache Server Information").
- **nginx**: `Server: nginx/1.x` header, `/nginx_status` or `/nginx-status` ("Active
  connections:"), `50x.html` error page footer.
- **IIS**: `Server: Microsoft-IIS/10.0`, `/web.config` 403 (exists-but-forbidden) vs 404
  (absent), `/trace.axd` ("Application Trace" if enabled), `/elmah.axd`.
- **Tomcat**: `Server: Apache-Coyote/1.1`, `/manager/html` → 401 realm `Tomcat Manager
  Application`, `/examples/jsp/index.html`, stack traces containing `org.apache.catalina` /
  `org.apache.jasper.JasperException`.
- **ColdFusion**: `/CFIDE/administrator` login, `/CFIDE/adminapi`, legacy
  `/CFIDE/wizards/common/utils.cfc?method=wizardHash` hash-leak pattern.
- **Grafana**: `/login` title "Grafana", `public/img/grafana_icon.svg`, `GET /api/health` →
  `{"database":"ok","version":"9.4.x"}`.
- **Kibana/Elasticsearch**: `/app/kibana`, `GET /api/status` → `{"name":"kibana",...}`, header
  `kbn-version`, raw ES root on `:9200` → `{"cluster_name":...,"version":{"number":...}}`.
- **Swagger/OpenAPI**: `/v2/api-docs` or `/v3/api-docs` → `{"swagger":"2.0"}`/`{"openapi":"3.0"}`,
  `/swagger-ui.html`, `/openapi.json`.
- **CGI/Perl legacy**: `/cgi-bin/` executable directory, named legacy scripts
  (`mailformpro.cgi`, `opac-search.pl`, `bid.cgi`).

## Testing Checklist

1. Status/monitoring endpoints first — `/server-status`, `/server-info` (Apache),
   `/nginx_status`/`/nginx-status` (nginx), `/manager/status` (Tomcat), `/api/health` (Grafana),
   `/api/status` (Kibana) — these are the cheapest high-signal probes and often unauthenticated.
2. Tomcat manager semicolon-path WAF bypass: if `/manager/html` is blocked, try
   `/..;/manager/html` or `/..;/..;/manager/html;` — the trailing/embedded `;` is historically
   used to smuggle past naive path-prefix WAF rules on servlet containers.
3. Tomcat default-credentials check: `tomcat_mgr_default_passwords.txt`-style pairs
   (`tomcat:tomcat`, `admin:admin`, `role1:role1`) — manager access with valid creds = direct
   WAR-deploy RCE. Do not brute-force broadly; a handful of well-known defaults only, within
   scope/rate-limit rules.
4. IIS debug surfaces: `/trace.axd` (ASP.NET request trace, if `<trace enabled="true">` was left
   on) and `/elmah.axd` (full exception log — stack traces, sometimes connection strings). Both
   are commonly forgotten in production.
5. ColdFusion legacy hash leak: `//CFIDE/wizards/common/utils.cfc?method=wizardHash` (note the
   double leading slash) — a historic (CVE-2010-era) pattern still found in unpatched
   installs; test with GET/HEAD only, do not attempt active hash extraction without scope.
6. Grafana default creds + unauthenticated API read: `/login` historically defaulted to
   `admin:admin`; even without creds, check `/api/dashboards` and `/api/datasources` for
   anonymous-access misconfig (`GF_AUTH_ANONYMOUS_ENABLED=true` is common in quick deployments)
   — datasource config can leak backend DB/API credentials.
7. Kibana Timelion/console: `/api/timelion/run` and `/api/console` can allow raw
   Elasticsearch query execution if auth/authz is misconfigured — treat as a potential NoSQL-
   injection-equivalent surface (see `memory/targets/nosqli.md`) and a path toward ES data
   exfiltration.
8. Swagger/OpenAPI doc exposure: pull every variant (`/v2/api-docs`, `/v3/api-docs`,
   `/swagger.json`, `/openapi.json`, `/swagger-ui.html`, `/redoc`, `/explorer`) — the spec itself
   is a full endpoint map including undocumented-elsewhere routes and param names; cross-reference
   against the shadow-API behavioral-diff workflow (`memory/targets/shadow-api.md`) for old
   versions of the same spec reachable via Wayback Machine.
9. CGI/Perl: fingerprint named legacy scripts by exact filename (`mailformpro.cgi`,
   `opac-search.pl`) since these map to known-vulnerable historic releases; test for classic
   shell-metacharacter/CRLF injection in any CGI param (`;`, `|`, `` ` ``, newline) — CGI scripts
   frequently pipe params straight to a shell or mail command.
10. Reverse-proxy header trust: Apache/nginx fronting Tomcat/app servers — confirm whether the
    front-end strips or trusts `X-Forwarded-*`/`Host`, since Tomcat/Spring behind a misconfigured
    proxy is a common host-header-injection and cache-poisoning amplifier
    (`memory/targets/host-header-injection.md`, `memory/targets/cache-poison.md`).
11. Never assume absence from a 404 on the canonical path alone for any of these — `ServerTokens
    Prod` (Apache), `server_tokens off` (nginx), custom error pages, and admin-path renaming are
    all routine hardening that hides the fingerprint without closing the surface. Confirm via a
    second independent signal before concluding "not present."

## Technique / Payload Library

- **Tomcat manager bypass**: `GET /..;/manager/html` — the embedded `;` segment is interpreted
  by some servlet containers as a path-parameter delimiter and dropped before routing, defeating
  WAF rules anchored on the literal `/manager/html` string.
- **IIS `web.config` presence probe**: compare response to a definitely-nonexistent `.config`
  path vs `/web.config` — a 403 (not 404) on the real path proves it exists but is blocked;
  pair with `.bak`/`~` suffix probes since the live file never serves its contents directly
  (it's parsed by IIS, not returned as text, unless misconfigured as a static MIME type).
- **ColdFusion `wizardHash`**: `GET //CFIDE/wizards/common/utils.cfc?method=wizardHash` (double
  slash is part of the historic payload, not a typo) — HEAD-only validation; full exploitation
  requires scope authorization.
- **Grafana anonymous API read**: `GET /api/datasources` without any `Authorization` header — if
  it returns 200 with a JSON array instead of 401/403, anonymous access is enabled.
- **Kibana ES passthrough**: `GET /elasticsearch/_search` or raw port `:9200/_search` — if either
  responds without auth, the entire index is queryable.
- **Swagger spec diffing for shadow endpoints**: pull `/v1/api-docs` AND `/v2/api-docs` (or
  version-prefixed equivalents) and diff the path lists — routes present in the old spec but
  missing from current docs are prime shadow-API candidates (old auth/validation logic may
  still be live and reachable even though undocumented).

## Known CVEs (high-signal sample)

- CVE-2018-7600 — (cross-ref, Drupal/Symfony stack on these servers) — see `cms-misconfig.md`.
- CVE-2021-39226 — Grafana unauthenticated/authenticated snapshot path traversal → RCE-adjacent,
  CVSS 9.8, via `/dashboard/snapshot/:key`.
- CVE-2021-43798 — Grafana plugin path-traversal arbitrary file read via
  `/public/plugins/<plugin>/../../../../etc/passwd`-style path (versions 8.0.0-beta1–8.3.0).
- CVE-2021-22151 — Kibana unvalidated user-supplied path loads arbitrary `.pbf` files (low
  severity, info-disclosure flavor).
- CVE-2023-26347 / CVE-2023-26360 / CVE-2023-29298 — Adobe ColdFusion improper access control,
  CVSS 7.5–8.6, affecting 2018/2021/2023 release lines — check version against these first on
  any ColdFusion target.
- CVE-2023-45648 / CVE-2024-21733 / CVE-2024-24549 — Tomcat input-validation / sensitive-error /
  HTTP-2 DoS bugs; moderate severity but easy to confirm via version string.
- CVE-2011-3192 — Apache byterange-filter DoS (Range header); CVE-2016-2161 — mod_auth_digest
  crash; both legacy but still found on unpatched appliances.
- CVE-2014-0088 / CVE-2014-0133 / CVE-2016-4450 — nginx SPDY-module RCE/heap-overflow bugs on
  very old nginx 1.3–1.5 builds — rare now but a definitive critical if the version matches.

## Known False-Positive Patterns

- 403 on a status/manager/admin path (`/server-status`, `/manager/html`, `/trace.axd`) proves
  the service exists and is gated — it is NOT itself a finding; only report if it is actually
  reachable (200, or 401 with a weak/default credential that authorization allows testing).
- Server header absent or generic (`Server: Apache` with no version, no `Coyote`) does not
  disprove the underlying technology — many ops teams strip version tokens deliberately.
- A reverse proxy (nginx/CDN) in front of Tomcat/Apache can overwrite or hide the `Server`
  header entirely — check `Via`, error-page footers, and behavioral fingerprints, not the
  header alone.
- Custom error pages suppress stack traces (`org.apache.catalina`, `JasperException`) — their
  absence doesn't rule out Tomcat.
- Swagger-UI 404 doesn't mean no spec exists — the JSON/YAML doc endpoints are independent of
  the UI wrapper; always probe both.

## Evidence Requirements

- Status-endpoint response body/JSON proving the service and (ideally) version.
- For any admin/manager/debug-panel access: screenshot or raw response showing it is reachable
  without valid auth, plus the exact bypass technique used if the canonical path was blocked.
- For CVE-specific findings: version-disclosure evidence placed side-by-side with the CVE's
  affected-version range (per AGENTS.md §8 baseline+attack pair where applicable).

## Related Writeups

- `writeups/processed/local-file-inclusion-lfi-how-we-got-lfi-in-apache-drill-recom-like-a-boss*.md`
  — LFI chain against an Apache-fronted service.
- `writeups/processed/remote-code-execution-rce-apache-strust-rce*.md` — Apache/Struts RCE
  pattern (framework-level, reinforces checking every component in the stack, not just the
  front-end web server).
- `writeups/processed/remote-code-execution-rce-rce-jenkins-instance*.md` — unauthenticated/
  misconfigured CI service RCE, same family of "ops tool left open" as Grafana/Kibana here; see
  also `memory/targets/cicd-security.md`.

## Sources

- `skills2/skills2/enriched-security-skills/{apache,nginx,iis,tomcat,cgi,coldfusion,grafana,
  kibana,swagger-api}/SKILL.md`
- `skills2/skills2/hunt-api-misconfig/SKILL.md`, `hunt-shadow-api/SKILL.md` (referenced by the
  swagger-api enriched skill for API-doc follow-on exploitation)
- `writeups/index.md` (keyword matches: apache, nginx, iis, tomcat, jenkins)
