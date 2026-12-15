# Multi-Tenant SaaS Isolation Failures — vuln-class knowledge base

> Distilled 2026-11-09 from live web research (trending-techniques sweep). Reference material
> only — NOT a confirmed finding. Promote any specific instance through the normal
> Exploitability Gate (AGENTS.md §10) before reporting.
>
> Distinct from `memory/targets/idor.md`/`memory/targets/api-authorization.md` (cross-USER within
> a tenant) — this file is specifically the cross-TENANT variant: the application correctly scopes
> objects to a USER, but the TENANT boundary itself (company/org/workspace) leaks through a layer
> the per-user authorization check never reaches. Especially relevant to B2B SaaS, cloud-IAM-
> adjacent targets, and shared-infrastructure LLM/RAG products.

## Attacker Model

Multi-tenant apps typically get per-user object authorization right (idor.md-style checks) but
miss the TENANT dimension in layers that sit BEHIND or AROUND the main authenticated API: caching,
background jobs, admin tooling, data export pipelines, and shared-infrastructure services (LLM
inference caches, search indices, message queues) that were built assuming single-tenant request
flow and had tenant scoping bolted on later, incompletely. The 2025 Entra ID actor-token flaw
(CVE-2025-55241) is the clearest large-scale confirmed example: a legacy API didn't validate which
TENANT an impersonation token originated from, so a token minted in the attacker's own (fully
legitimate) tenant was accepted as valid for impersonating users in ANY other tenant globally.

## Testing Checklist

1. Register two accounts in TWO DIFFERENT tenants/orgs/workspaces (not just two users in the same
   tenant — this is the critical setup difference from standard IDOR testing).
2. Check whether CACHE KEYS include the tenant identifier. Look for cached responses, computed/
   aggregated data (reports, dashboards, search results) that might be keyed only on a resource
   ID or query hash WITHOUT the tenant ID folded in — request the same resource-id/query from
   Tenant B and see if Tenant A's cached result comes back.
3. Enumerate BACKGROUND JOBS, scheduled tasks, export/reporting pipelines, and admin/internal
   tooling separately from the main API — these commonly sit behind a different auth/middleware
   layer (or none at all internally) and skip the tenant filter the main API enforces. Look for:
   CSV/data export endpoints, "regenerate report" buttons, webhook/notification delivery, bulk
   operations, and any admin panel that lets support staff "view as" a tenant.
4. Test impersonation/actor/service-account tokens specifically for tenant binding: does the
   token's issuing context (which tenant minted it) get validated by the CONSUMING service, or
   is any validly-signed token from ANY tenant accepted as if it could represent any other tenant?
5. If the backend uses Row-Level Security (RLS) or an equivalent DB-level tenant filter: find any
   code path that uses an elevated/service-role DB connection that bypasses RLS (migrations,
   admin scripts, certain ORM raw-query escape hatches) and check if that path is reachable
   (directly or via a chained bug) from a tenant-scoped request.
6. For shared-LLM/RAG-backed features specifically: check whether a vector database or inference
   KV-cache is shared across tenants with only a soft/application-level filter — prompt-prefix
   cache sharing has been shown to let an attacker infer fragments of another tenant's cached
   prompts via timing side-channels. Check whether retrieval results can EVER return a document
   tagged to a different tenant_id, even transiently (race condition during ingestion is a common
   gap).
7. Test tenant-switching UI flows (SSO into multiple orgs, "switch workspace" dropdowns) for
   session/token confusion: does switching tenants in the UI properly invalidate/rescope the
   underlying token, or can a stale token for Tenant A still hit Tenant-B-scoped endpoints after
   switching?
8. Subdomain/custom-domain multi-tenancy (tenant-a.app.com vs tenant-b.app.com): check whether
   session cookies are scoped to the specific tenant subdomain or to the parent domain broadly
   (a parent-domain-scoped cookie is itself a cross-tenant leak vector) — cross-ref
   `memory/targets/session-management.md`.

## Technique / Payload Library

**Cache-key tenant-dimension probe:**
```
1. As Tenant A, request a resource/report that's expensive enough to likely be cached
   (GET /api/reports/summary?period=2026-Q3).
2. As Tenant B (different account, different org), request the SAME query shape immediately after.
3. Diff the response -- if Tenant B receives Tenant A's data (or a response that couldn't be
   Tenant B's own, e.g. different company name/numbers embedded), the cache key is missing
   the tenant dimension.
```

**Background-job/export tenant-filter probe:**
```
1. Trigger an export/report-generation job as Tenant A, capture the resulting file/job ID.
2. As Tenant B, try to access the job status/result endpoint using Tenant A's job ID.
3. Separately: look for any admin/support "view as tenant X" feature and test whether switching
   back fully drops Tenant X's data context from subsequent requests.
```

**Actor-token tenant-binding probe (where impersonation/service tokens exist):**
```
1. Obtain a legitimately-issued actor/service token FOR YOUR OWN tenant.
2. Attempt to use it against an API that should only accept tokens minted for a DIFFERENT
   (target) tenant -- check whether the consuming service validates the token's origin tenant
   claim, or only its signature validity.
```

## Known False-Positive Patterns

- Identical UI/branding/empty-state screens across tenants (by design, e.g. a shared public
  template) returning the same content is not a leak — confirm actual tenant-specific DATA
  crosses the boundary, not just shared presentation layer.
- A "noisy neighbor" performance issue (one tenant's load affecting another's latency) is a
  reliability/capacity issue, not an isolation/security finding, unless it crosses into an actual
  data leak.
- Cache-hit behavior that's actually scoped correctly but LOOKS cross-tenant because both test
  tenants happen to have identical underlying data (e.g. both on a free trial with sample/seed
  data) — confirm with tenants that have genuinely distinct, identifiable data.

## Evidence Requirements

- Two tenant accounts, each with recognizably distinct seeded data, with a captured request/
  response pair showing Tenant B's request returning (or being influenced by) Tenant A's data.
- For background-job/export findings: the specific job/export ID and the cross-tenant access
  request/response, not just "the endpoint exists."
- For actor-token findings: the token (redacted appropriately) and the specific cross-tenant API
  call it was accepted for, with the expected-vs-actual tenant context made explicit.

## Sources

- [Penetration Testing for Multi-Tenant SaaS Architectures 2026](https://www.appsecure.security/blog/penetration-testing-for-multi-tenant-saas-architectures) — accessed 2026-11-09.
- [SaaS Multi-Tenancy Security: Tenant Isolation Failures, Cross-Tenant Data Leakage, and Noisy Neighbour Attacks](https://aquilax.ai/blog/saas-multi-tenancy-isolation-failures) — accessed 2026-11-09, cache-key and background-job/admin-tooling bypass patterns.
- [Multi-Tenant SaaS Security Testing: How to Prevent Cross-Tenant Data Leaks](https://bugstrix.com/blogs/multi-tenant-saas-security-testing-how-to-prevent-cross-tenant-data-leaks/) — accessed 2026-11-09 (prevalence figures are vendor-anecdotal, treat as directional not statistical).
- CVE-2025-55241 (Microsoft Entra ID actor-token tenant-validation flaw) — referenced across multiple of the above secondary sources; verify directly against the Microsoft Security Response Center advisory before citing in a report. Legacy Azure AD Graph API accepted impersonation tokens without validating their originating tenant; fixed globally July 2025, no evidence of in-the-wild abuse reported by Microsoft.
- Shared-LLM KV-cache cross-tenant inference leak: referenced via a 2025 study on prompt-prefix cache sharing recovering portions of other users' queries; related OWASP LLM08:2025 covers cross-context information leaks in shared vector-database/multi-tenant LLM deployments — cross-ref `memory/targets/llm-ai.md`.

Cross-refs: `memory/targets/idor.md`, `memory/targets/api-authorization.md`, `memory/targets/cloud-iam.md`, `memory/targets/session-management.md`, `memory/targets/llm-ai.md`.
