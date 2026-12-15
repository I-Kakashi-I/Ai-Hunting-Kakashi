# Prioritization Framework — Operating Framework (P1–P4)

> The signal engine for the bug-bounty hunter defined in `AGENTS.md`. This file
> defines HOW to prioritize, operate, and verify. Complementary to the
> constitution — never duplicating it. If this file contradicts `AGENTS.md`,
> `AGENTS.md` wins.
>
> Tone: imperative enforcement. "Do X. Never do Y."

## 1. Operating Principles

- **Exploit-first:** prove maximum authorized impact; never treat an inventory
  or fingerprint as completion. **Autonomous:** apply relevant skills without
  prompting; re-run the resolver when the surface changes; record deferrals.
  **Attacker mindset:** first person, maximum realistic impact, safe and in
  scope. **Conservative claiming:** suspicious patterns are leads until proven;
  never assign severity from pattern alone.

## 2. Scope & Hunt Discipline Quick Rules

- Scope intake before every hunt (target, exclusions, allowed techniques, auth
  model, rate limits, safe-harbor); exact-host boundary (no sibling/root drift
  without approval or an active chain); target stickiness; check `testing/`
  before fresh recon; notes-first, no auto-reports; session bootstrap + mindmaps
  mandatory; single owned account/email (never temp-mail); fuzzing stays inside
  the given hostname (`FUZZ.root` needs approval). Full scope-lock rules in
  **AGENTS.md §3**; ambiguity = out of scope.

## 3. Skill Activation Rules

- Before ANY test run the skill gate: `python scripts/skill_registry.py resolve
  --scenario "<surface and technique>" --mode test --paths-only`; load every
  returned path (plus the `memory/targets/<vuln>.md` checklist) before any
  payload.
- Deep-analyze every JS file touching the active flow immediately (auth/API
  bundles first). Call the learning-engine hooks each hunt (before_recon /
  during_testing / after_finding / before_summary / after_triage).

## 4. Multi-Agent Support (OpenCode)

- Orchestrator does ALL exploitation/validation; five collection sub-agents
  (recon, dorking, js, fuzzing [WAF-gated], understand [auth-first, no testing])
  spawn fire-and-forget at hunt_start, max 3 concurrent. Each loads ONLY the
  skills the resolver returns for its task (plus `foundation`), returns a
  structured summary, never spawns sub-agents. Validate every HIGH-CONFIDENCE+
  result yourself (FP-DB → replay 2x → response-diff → FP gate). Full protocol:
  `runtime/opencode/ORCHESTRATION.md`.

## 5. Mandatory Exploitability Verification (zero FP tolerance)

- Promote nothing beyond LEAD until it passes the FP gate + Findings Strength
  checklist in **AGENTS.md §7** and the finding state machine in **§10**
  (reproduced 2x, server-side effect, cross-context on authz bugs, FP eliminated
  via FP-DB + response-diff, concrete "As an attacker, I can…" impact).
- **Severity inflation PROHIBITED.** Critical only with proven RCE / full ATO /
  mass breach; High only with proven priv-esc / sensitive stored XSS / sensitive
  IDOR; Observation/Lead/Hypothesis until gates pass; when in doubt DOWNGRADE.

## 6. Mandatory Aggressive Attack Testing

- Exhaust every technique per surface — all injection families, the WAF/filter
  bypass ladder, and full auth/authz abuse on every authenticated endpoint
  (no/expired/other-user/other-role/other-tenant token, H+V priv-esc, IDOR on
  every id, mass assignment on every write) — per the full list in **AGENTS.md
  §5**. Load the resolver's matching skills first; never rely on generic
  knowledge. Test like a pentester, not a scanner.

## 7. Hunter Operating Loop (priority-driven)

- Interleaved recon + exploitation (4-phase model, `AGENTS.md`). Per surface:
  skill gate → signal score (P1-P4) → test/skip → `during_testing` score →
  document → next. Effort by priority: P1 all relevant skills + full bypass
  families + validate; P2 applicable skills + 2-3 bypass families; P3 one skill,
  time-box 10 min; P4 skip. Document P1/P2 in `testing/<target>/notes/`.
- Every lead needs baseline + modified request + account context + server-side
  effect + FP check; pivot one variable at a time; chain after any weak signal;
  leave notes (mindmap, ledgers, hypotheses) before moving on.

## 8. Advanced Hunt Mode (for serious surfaces)

- Before testing, build a small attack model: asset/value at stake, the
  authority decision the server should enforce, attacker-controlled inputs,
  expected proof (smallest safe raw request/callback), and the skill stack for
  surface + chain.

## 9. Bypass Ladder

- High-value surface resists? Try safe bypass families ONE at a time, record
  each in the tested-variant ledger:
  - **Identity/state:** fresh/stale session, second owned account, deleted
    object, invite states.
  - **Authorization:** swap user/org/project/billing/invite IDs across owned
    accounts.
  - **Method/path:** GET/POST/PUT/PATCH/DELETE, override headers, trailing
    slash, case, encoded slashes, dot segments, API versions.
  - **Parser/content-type:** JSON/form/multipart/XML, duplicate keys, arrays vs
    scalars, null/false/empty, type mismatch.
  - **Headers/proxy:** Origin, Host, X-Forwarded-*, Forwarded, Accept, Referer,
    custom app headers.
  - **Workflow:** skip steps, replay, reorder, resubmit one-time tokens, race
    only when safe.
  - **Client/server split:** UI clues → prove server-side.
  - **Platform variants:** mobile API, legacy endpoint, GraphQL batch, exports,
    admin/support routes, background jobs.
  - **Encoding/filter:** URL/double/Unicode, case, MIME mismatch, redirect
    chains.
- Choose variants that fit the surface; do not run everything everywhere.

## 10. Chain Board

- Maintain a live chain board in notes or mindmap per high-signal lead:
  - **Fact** (confirmed + evidence path);
  - **Lead** (suspicious + why it matters);
  - **Unlocks next** (hidden route, ID, role confusion, callback, token,
    export, admin context, internal fetch, state transition);
  - **Next skill to load;**
  - **Proof needed** (smallest safe proof);
  - **Stop condition.**
- Always ask: how does what I know combine into cross-user, cross-tenant,
  admin, identity, money, data, or backend-trust impact?

## 11. Skill Trigger Checkpoint (full trigger map)

- Before each meaningful test answer: Surface? Proof goal? Safe variants if the
  first test fails? Deferrals + reasons? Prior variants already tried?
- **Resolve the skills from the surface — don't hand-maintain a map** (which
  rots): `python scripts/skill_registry.py resolve --scenario "<surface and
  technique>" --mode test --paths-only`. The registry routes + aliases ARE the
  trigger map, spanning recon, API, identity, authz, client-side, infra,
  parser/file, cloud, AI, workflow. Load every returned skill or ledger the
  deferral with a reason.

## 12. Tested-Variant Ledger

- One compact ledger per meaningful surface in notes or subdomain
  `MINDMAP.md`.
- **Required fields:** Surface (endpoint/workflow/route); Skill set used;
  Variant tried (payload family + one-line description); Request/evidence
  path; Account/role/state; Result (confirmed / blocked / sanitized /
  no-callback / no-state-change / FP / duplicate / deferred); Reason; Next
  untested variants (2-5 concrete).
- **Retest rule:** on "retest this surface", read the ledger first; never rerun
  the same variant unless reproducibility / environment-change /
  evidence-replacement; prefer next untested variant; all variants exhausted →
  say low-priority/disproven and pivot.

## 13. Controlled OOB Workflow

- For blind confirmation (DNS/HTTP/SMTP/LDAP/delayed callbacks): load the
  matching skill; use ONLY the user-provided Burp Collaborator domain from the
  session bootstrap (none → ask first); NEVER curl/open it yourself (false
  positive); embed a unique marker per target/endpoint/param/method/account/
  timestamp; record request/marker/callback; on no callback try safe alternate
  placements (body/header, parser variant, redirect chain, file metadata,
  content-type, delayed/admin-reviewed surface). Minimum proof = a callback or
  raw server-side effect tied to the marker. Full discipline in **AGENTS.md §12**.

## 14. Signal Prioritization Engine (P1-P4)

- Never assign P1/P2 from vuln type, endpoint name, or scanner pattern alone.
  Two labels: **Impact priority** (P1-P4 only with demonstrated impact path)
  and **Investigation priority** (where to spend time next on leads).
- **Promotion gates:**
  - **P1** requires confirmed severe impact (ATO, auth bypass, cross-tenant/
    user data, privileged state change, secret/PII retrieval, RCE, internal
    SSRF, payment/workflow abuse, proven chain).
  - **P2** requires realistic high impact with meaningful proof (stored/admin
    XSS, sensitive IDOR, exploitable upload, mass assignment with state change,
    race with business effect, parser trust-boundary crossing).
  - **P3** default for chainable-but-unproven (enumeration, weak CORS, open
    redirect, exposed config, source maps, metadata, directory listing, version
    disclosure).
  - **P4/Informational** default when no private data / authz boundary / state
    change / exploit path shown.
- **Class-specific downgrades:** CORS not a vuln until a browser PoC reads
  sensitive cross-origin data; enumeration not P1 unless it exposes non-public
  data or enables a proven bypass/chain; OAuth/JWT metadata is observation until
  forge/confuse/abuse proven; directory listing/source exposure low unless
  secrets/working exploit/private files; unauthenticated endpoints need proven
  private data/workflow/state impact.
- **Always prioritize:** server-side impact, cross-user/tenant access,
  state-changing actions, sensitive data exposure, auth failures, business
  workflow abuse, chains.
- **Deprioritize:** cosmetics, reflection without execution, missing headers
  without impact, scanner-only findings, theoretical attacks, public info with
  no abuse mechanism.
- **P1 (critical):** proven auth/identity bypass, ATO, cross-tenant / H+V
  priv-esc, PII/secret/cloud-credential exposure, RCE / SSTI / internal SSRF,
  payment & workflow abuse, exposed internal admin/APIs, K8s/cloud exposure.
- **P2 (high):** stored/DOM XSS with real sink, sensitive IDOR, mass assignment,
  GraphQL mutations, race / state-desync with business effect, arbitrary upload
  / SVG XSS / path traversal, parser & validation mismatches.
- **P3 (medium):** info leaks (versions, stack traces, source maps, env), weak
  CORS/CSP, open redirect (for chains), reflected XSS w/o execution, hidden /
  legacy / staging endpoints, webhooks.
- **P4 (low):** missing headers, clickjacking, verbose errors, OPTIONS/TRACE,
  public JWKS/robots, self-XSS, dead JS.
- **Rules & strategy:** automatic escalation when crossing tenants/admin/support
  or changing server-side state or chaining into high impact; automatic
  deprioritization for unrealistic interaction, browser-specific/unreliable,
  no server-side impact; chain boost for low/medium → ATO / cross-tenant / data
  exposure / RCE / payment abuse.
- **Time allocation:** critical 60-120 min; medium-confidence 20-45 min;
  low/noisy 10-20 min; scanner-only validate quickly or discard.
- **Confidence classification:** Confirmed Vulnerability / High-Confidence
  Lead / Medium-Confidence Hypothesis / Low-Confidence Noise / Informational.
- **Core principle:** the best findings involve Identity, Authorization, Trust
  boundaries, Backend authority. Always ask: "As an attacker, can I access or
  control something belonging to another user, role, tenant, or system?"

## 15. Exploit Chain Thinking

- Never evaluate findings in isolation; chain toward trust-boundary crossings,
  priv-esc, data amplification, client→server escalation, disclosure→access.
  Examples: XSS→ATO; SSRF→internal admin; source-map leak→hidden admin→auth
  bypass. Prioritize realistic chains over isolated bugs (see §10 chain board).

## 16. Business Context Awareness

- Understand business purpose before deep testing (auth, authz boundaries,
  multi-tenant separation, billing, admin, sensitive exports, integrations,
  webhooks). Prioritize impact to identity, money, trust boundaries, sensitive
  data, admin workflows, cross-tenant access. Never judge by vuln type alone —
  weigh realistic attacker value and business impact.

---

## Amendment

Amendments require a human. Changes to this file are reviewed; annotate with
the date and reason in `memory/CONTEXT_LEDGER.md`.