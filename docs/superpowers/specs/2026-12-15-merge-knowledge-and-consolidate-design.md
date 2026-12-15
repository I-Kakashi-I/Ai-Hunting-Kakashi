# Design — Import BugBountyRunner knowledge + consolidate/fix the Kakashi rig

- **Date:** 2026-12-15
- **Base repo (home of result):** `D:\Work\Ai-Hunting-Kakashi` ("this project / ai")
- **Source of knowledge:** `D:\Work\BugBountyRunner` (left untouched)
- **Authorized by:** repo owner (kakashi / it@wagdymoamen.com) — satisfies the
  `AGENTS.md` "Amendments require a human" clause; logged in `CONTEXT_LEDGER.md`.

## Intent / why

Make this project **more powerful without raising per-agent token cost**. Two
moves that reinforce each other:

1. **Import** BugBountyRunner's *reports + knowledge* (its "learn curve") — the
   accumulated learning this repo lacks.
2. **Consolidate + fix** the framework (from the weakness review): cut the
   redundant always-loaded prose, fix the broken resolver and scorer, close the
   skill/knowledge gaps, resolve the self-contradictions.

Power and economy come from the same cut: the imported knowledge is loaded
**on demand**, so it never hits boot tokens; the consolidation shrinks what
*is* loaded every session.

## Goals

- This repo's agent boots and hunts with Runner's full knowledge base.
- Per-agent token load at boot and per-test goes **down**, not up.
- The resolver returns the *right* skills; the scorer escalates real impact.
- No internal contradictions left between the core docs.

## Non-goals

- Not turning this repo into BugBountyRunner. Runner's tooling — VPS rig,
  Burp/Caido proxy config, `web/`, its `scripts/`, `runtime/`, `opencode` wiring
  — is **out of scope**. Base = this repo; its framework stays.
- Not changing scope-lock policy or testing any live target.
- Not a literal git merge of the two (unrelated histories).

## Anti-goals (would make this a failure even if it "works")

- Clobbering this repo's **authoritative scope table** in
  `memory/CONTEXT_LEDGER.md` with Runner's. Scope must survive intact.
- Bloating the boot path. If boot tokens go up, the consolidation failed.
- Overwriting a richer file with a thinner one.

## Approaches considered

- **A — Surgical fixes only** (no import): fixes the bugs but leaves the agent
  knowledge-poor (4 toy write-ups, 5 class files). Rejected: ignores the import
  the user asked for.
- **B — Full framework merge** (pull Runner's skills/registry/VPS/proxies in):
  maximal power but it *is* "turn this into Runner," contradicts base=this-repo
  and the token goal (38 skills to load). Rejected.
- **C — Knowledge import + consolidate/fix (chosen).** Copy only *reports +
  knowledge* (`writeups/`, `memory/` brain), keep this repo's framework, then
  lean the core and fix the automation. Matches "reports and knowledge … this
  repo is base" + "consolidate + fix (both)."

## Plan

### Part 1 — Knowledge import (data copy, additive)

Copy from `BugBountyRunner/` into this repo, **overwriting thinner duplicates,
never the scope ledger**:

- `writeups/` — processed corpus (~1,549), `metadata/`, `checklists/`, `feeds/`.
  → the "reports."
- `memory/targets/*.md` — ~85 per-class knowledge files (this repo has 5).
- `memory/` brain: `patterns.md`, `report-lessons.md`, `tech_lessons.md`,
  `triage-lessons.md`, `web-pentest-checklist.md`, `*-idea-pack.md`,
  `VECTOR_BANK.md`, `money-classes.md`, `recon-guardrails.md`,
  `target-selection.md`, `OOS_FILTERS.md`, `ALREADY_REPORTED.md`,
  `signal_decay_index.json`.
- **Preserve (do NOT overwrite):** `memory/CONTEXT_LEDGER.md` scope table,
  `memory/FALSE_POSITIVE_DB.md` (merge entries if any), and this repo's
  `AGENTS.md` / `prioritization.md` / `runtime/` / `scripts/`.
- Then run this repo's pipeline (`scripts/update_steps.py` index + learn) to
  rebuild `writeups/index.md`, `memory/report-lessons.md`, and
  `agent-briefing.md` from the enriched corpus. Compatible — same pipeline/format
  in both repos (verified).

### Part 2 — Consolidate (token diet on the always-loaded core)

- **One lean boot read.** Stop `AGENTS.md`, `prioritization.md`,
  `ORCHESTRATION.md`, `agent-briefing.md` from repeating each other. Each keeps
  its unique job; cross-duplicated rules cited once. Target: meaningfully fewer
  boot tokens.
- **Sub-agents load only resolver-returned skills for their task**, not *all*
  registered skills (today's rule in `ORCHESTRATION.md` §3.3 / `prioritization`
  §4). Biggest per-agent win.
- **Collapse the per-test reading chain**: read `memory/targets/<vuln>.md` (now
  rich) first; fall back to methodology only if absent (rare now).

### Part 3 — Fix (power, from the review)

- **Resolver** (`scripts/skill_registry.py`): replace raw token-overlap with
  explicit scenario→skill routes; kill the "testing" poison-token effect; where
  no skill file exists, resolve to the `memory/targets/<class>.md` knowledge so
  the gate always yields something correct. Add a resolution-correctness test.
- **Scorer** (`learning_engine/scoring/`): fix the dead `BOOSTS` (cross_tenant,
  admin_bypass, sensitive_data, chainable, payment_impact, state_changing
  currently score 0); make impact amplifiers actually escalate.
- **Contradictions:** methodology "stop at first confirmation" → align with
  "chain, don't stop"; reconcile the `confidence ≥ 0.8` vs `confirmed = 0.70`
  threshold clash; register the orphan `master-bugbounty-rules` +
  `learning-engine-integration` foundation skills and fix the `--with-foundation`
  route.
- **FP signature-hash:** document it as a heuristic (its length+substring inputs
  are volatile on live apps); keep but stop presenting it as deterministic.

### DECIDED — missing skill *playbooks* (CONFIRMED by owner)

Copy the skill playbooks this repo lacks (XXE, command injection, CORS,
host-header, HTTP smuggling, SAML, websocket, cloud, LLM, rce, cache-poison,
aspnet, auth-flows, disposable-identity…) from Runner — they're "knowledge" —
register them, so the catalog matches the mandate without hand-writing them.
Runner's *tooling* (VPS/proxy/project-specific skills like `vps-infra`,
`vps-watchdog`, `caido-proxy`, `firefox-browser-control`, `mcp-tools`) stays
**out** unless it applies to this repo's runtime.

### Part 4 — Wire the added skills into opencode (owner-requested)

For every imported skill:

- Add a `skills` entry to `runtime/registry.json` (name, file, phase, severity,
  aliases, tags) and extend `aliases` + `routes` so the resolver reaches it by
  scenario (this is also where Part 3's resolver fix lands).
- Generate the runtime copy `.agents/skills/<id>/SKILL.md` via
  `python scripts/skill_registry.py generate`.
- Update the opencode agent definitions in `runtime/opencode/agents/*.md` so the
  relevant collection/exploit agents declare the new skills they own (agent↔
  registry drift fails CI per `loader.md`), and add/extend
  `.opencode/commands/*.md` routes if a new command surface is warranted.
- Keep green: `python scripts/skill_registry.py check` (files exist, aliases
  round-trip, runtime copies in sync, agents reference known skills) and
  `python scripts/runtime_preflight.py`.

## Sequencing (checkpointed so nothing runs away)

1. Safety: snapshot scope ledger + FP DB; confirm clean git.
2. Part 1 import (copy + regenerate), verify boot still passes
   `runtime_preflight`.
3. Part 3 fixes (code + tests green).
4. Part 4 wire added skills into opencode (registry + generate + agents +
   `check`).
5. Part 2 consolidation (doc edits).
6. Final: `runtime_preflight` green, `skill_registry check` green, resolver test
   green, show before/after boot token estimate, log amendment in
   `CONTEXT_LEDGER.md`.

## Left to the builder

- Exact de-duplication wording when overwriting the 16 overlapping
  `memory/targets` files (take Runner's richer version).
- Final lean structure of the 4 core docs (unique-job split).
