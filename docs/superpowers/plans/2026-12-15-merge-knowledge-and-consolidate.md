# Import BugBountyRunner Knowledge + Consolidate/Fix — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give this repo's agent BugBountyRunner's full hunt knowledge while *lowering* per-agent token cost, and fix the broken resolver/scorer/contradictions — base stays this repo.

**Architecture:** Three moves. (1) Copy Runner's `writeups/` + `memory/` brain + the missing skill playbooks into this repo (on-demand data, no boot cost). (2) Fix the resolver (right skills, no poison token, tech routes), the scorer (impact signals score > 0), the foundation route, and the doc contradictions — all TDD. (3) Consolidate the always-loaded core docs and make sub-agents load only resolver-returned skills.

**Tech Stack:** Python 3 (stdlib, `unittest`, `argparse`, `sqlite3`), Markdown, JSON. Same pipeline in both repos (`scripts/update_steps.py`, `scripts/skill_registry.py`).

**Spec:** `docs/superpowers/specs/2026-12-15-merge-knowledge-and-consolidate-design.md`

## Global Constraints

- Base repo = `D:\Work\Ai-Hunting-Kakashi`. Source = `D:\Work\BugBountyRunner` (read-only, never modified).
- **Never overwrite** `memory/CONTEXT_LEDGER.md` (authoritative scope). **Merge, never replace** `memory/FALSE_POSITIVE_DB.md`.
- **Out of scope to import:** Runner tooling skills `caido-proxy`, `firefox-browser-control`, `mcp-tools`, `vps-infra`, `vps-watchdog`, and Runner's `scripts/`, `runtime/`, `web/`, `opencode.json`.
- Every Python change ships with passing tests (AGENTS.md §13). Run full suite with `python -m pytest` (or `python scripts/test_*.py`) before each commit.
- `python scripts/skill_registry.py check` and `python scripts/runtime_preflight.py` MUST exit 0 at the end of every task that touches the registry or files it lists.
- Imported skill registry metadata (`phase`, `severity`, `aliases`, `tags`) is copied **verbatim** from Runner's `runtime/registry.json`; don't invent it.
- Commit after each task. Git attribution footer: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

## Review Focus

- **Scope ledger survives the import** — after Task 2, `memory/CONTEXT_LEDGER.md` still contains the 3 original in-scope rows and none of Runner's. (Test: Task 2 grep assertion.)
- **FP DB merge is additive** — no original FP rows lost. (Test: Task 2 grep assertion.)
- **Resolver no longer drowns the right skill under "testing"** — `idor-testing on user profile` ranks `idor` first; generic `testing` alone does not return `api-testing`/`graphql` at the top. (Test: Task 4.)
- **Scorer escalates impact** — `{cross_tenant, admin_bypass}` scores > 0 and above a lone low-value signal; boost still multiplies. (Test: Task 5.)
- **Foundation skills survive phase filtering** — `resolve_with_options(..., mode='test', with_foundation=True)` still begins with the foundation skills. (Test: Task 6.)
- **A mandated class with no exact route still resolves to something correct** — `xxe`, `cors`, `command injection` each return their own skill. (Test: Task 4.)

---

### Task 1: Safety snapshot + working branch

**Files:** none created; git only.

- [ ] **Step 1:** Confirm clean tree: `git status --porcelain` (expect only the untracked `docs/superpowers/` spec+plan). Create branch: `git checkout -b merge-knowledge-consolidate`.
- [ ] **Step 2:** Snapshot the two protected files to the scratchpad: copy `memory/CONTEXT_LEDGER.md` and `memory/FALSE_POSITIVE_DB.md` to `C:\Users\m.mounir\AppData\Local\Temp\claude\s\953756253305\scratchpad\`.
- [ ] **Step 3:** Record baseline boot-token estimate: `wc -w AGENTS.md prioritization.md runtime/opencode/ORCHESTRATION.md agent-briefing.md` → note the total in the final report.
- [ ] **Step 4: Commit** the spec + plan: `git add -- docs/superpowers && git commit -m "docs: design + plan for knowledge merge and consolidation"`.

---

### Task 2: Import Runner's reports + knowledge (data)

**Files:**
- Create/overwrite: `writeups/**` (processed, metadata, checklists, feeds), `memory/targets/*.md`, and the `memory/` brain files listed below.
- Preserve: `memory/CONTEXT_LEDGER.md`; merge-only: `memory/FALSE_POSITIVE_DB.md`.
- Regenerate: `writeups/index.md`, `memory/report-lessons.md`, `agent-briefing.md`.

**Interfaces:**
- Produces: a populated corpus + `memory/targets/<class>.md` for ~85 classes, consumed by the resolver fix (Task 4) and the reading-chain consolidation (Task 8).

- [ ] **Step 1:** Copy corpus: `cp -r ../BugBountyRunner/writeups/* writeups/` (processed, metadata, checklists, feeds, sources, index — index will be regenerated).
- [ ] **Step 2:** Copy per-class knowledge: `cp ../BugBountyRunner/memory/targets/*.md memory/targets/` (overwrites the 16 thin duplicates with Runner's richer versions; adds ~70 new).
- [ ] **Step 3:** Copy the brain files (explicit list, so the two protected files are never in it): `patterns.md`, `report-lessons.md`, `tech_lessons.md`, `triage-lessons.md`, `web-pentest-checklist.md`, `*-idea-pack.md`, `VECTOR_BANK.md`, `money-classes.md`, `recon-guardrails.md`, `target-selection.md`, `OOS_FILTERS.md`, `ALREADY_REPORTED.md`, `signal_decay_index.json`, `QUICK_START_NEW_CAPS.md`, `proposed-amendment-pipeline.md` from `../BugBountyRunner/memory/` → `memory/`.
- [ ] **Step 4:** Merge FP DB: append Runner's `## Active FP patterns` rows (if any) under this repo's Active section; leave this repo's header/format intact.
- [ ] **Step 5:** Regenerate derived files: `python scripts/update_steps.py index` then `python scripts/update_steps.py learn` (fallback: `bash scripts/update.sh` offline). Expected: `writeups/index.md` count jumps to ~1549; `agent-briefing.md` knowledge state rebuilt from the real corpus.
- [ ] **Step 6: Verify protected files + boot.**

Run:
```
grep -c '| test.example.com | in' memory/CONTEXT_LEDGER.md   # expect 1
grep -c '| dell.com | in' memory/CONTEXT_LEDGER.md            # expect 1
grep -c '| pentest-ground.com' memory/CONTEXT_LEDGER.md       # expect 1
python scripts/runtime_preflight.py --quiet                   # expect exit 0
```
Expected: all scope rows present, preflight PASS.

- [ ] **Step 7: Commit:** `git add writeups memory agent-briefing.md && git commit -m "import BugBountyRunner writeups corpus + memory knowledge base"`.

---

### Task 3: Import + register the missing skill playbooks

**Files:**
- Create: `skills/<id>.md` for each imported skill; `.agents/skills/<id>/SKILL.md` (via `generate`).
- Modify: `runtime/registry.json` (skills, aliases, routes), `scripts/test_skill_registry.py` (budget).

**Interfaces:**
- Produces: registered skill ids reachable by the resolver; consumed by Task 4 (resolver tests) and Task 9 (opencode agent wiring).

**Import set** (vuln/knowledge): `aspnet`, `aspnet-viewstate`, `auth-flows`, `cache-poison`, `cors`, `disposable-identity`, `http-smuggling`, `llm-ai`, `rce`, `windows-command-injection`, `xxe`.
**Workflow set** (pair with imported memory; import only if their `SKILL.md` has no dependency on a skipped tooling skill — else drop): `already-reported`, `chain-board`, `dedup-checker`, `oos-filters`, `report-after-triage`, `signal-decay`, `vector-bank`.

- [ ] **Step 1:** Copy each selected `skills/<id>.md` from `../BugBountyRunner/skills/`. For `rce` (file exists in Runner but unregistered), copy the file too.
- [ ] **Step 2:** Add a `skills` entry per imported id to `runtime/registry.json`, copying `phase`/`severity`/`aliases`/`tags` verbatim from Runner's registry; for `rce`, author an entry: `phase: exploit`, `severity: critical`, aliases `[rce, remote-code-execution, code-execution, command-exec]`, tags `[injection, server-side, critical]`.
- [ ] **Step 3:** Extend `routes` by adopting Runner's richer routes (`infrastructure`, `ai`, `dedup`, `chain`, `unconventional`) and adding the new classes to existing routes (`injection` += `xxe`, `windows-command-injection`, `rce`; `server-side` += `xxe`, `rce`; `client-side` += `cors`; `high-impact` += `rce`, `xxe`). Drop any route member that is a skipped tooling skill.
- [ ] **Step 4: Update the budget test** in `scripts/test_skill_registry.py`: `test_skill_count_within_budget` bounds change from `(10, 20)` to `(20, 45)` — deliberate, documented in the commit (catalog intentionally grew). Do NOT delete the test.
- [ ] **Step 5:** Generate runtime copies: `python scripts/skill_registry.py generate`.
- [ ] **Step 6: Verify:** `python scripts/skill_registry.py check` (exit 0) and `python scripts/test_skill_registry.py` (all pass).
- [ ] **Step 7: Commit:** `git add skills .agents/skills runtime/registry.json scripts/test_skill_registry.py && git commit -m "register imported skill playbooks (vuln + workflow) in the opencode registry"`.

---

### Task 4: Fix the resolver (right skill, no poison token, tech routes)

**Files:**
- Modify: `scripts/skill_registry.py`, `runtime/registry.json` (add `tech_routes`), `scripts/test_skill_registry.py`.

**Interfaces:**
- Consumes: registry from Task 3.
- Produces: `resolve(registry, scenario)` ordered so exact route > alias > fuzzy(alias-folded, stopword-filtered) > tech tokens; `match_tech_tokens(registry, scenario) -> list[str]`.

- [ ] **Step 1: Write failing tests** in `scripts/test_skill_registry.py` (class `TestResolverQuality`):
```python
def test_class_with_no_exact_route_resolves_to_own_skill(self):
    for scenario, expected in [("xxe", "xxe"), ("cors misconfiguration", "cors"),
                               ("command injection", "windows-command-injection")]:
        sids = sr.resolve(self.registry, scenario)
        self.assertIn(expected, sids, f"{scenario} -> {sids}")

def test_poison_token_does_not_bury_right_skill(self):
    sids = sr.resolve(self.registry, "idor-testing on user profile endpoint")
    self.assertEqual(sids[0], "idor")

def test_generic_testing_word_is_a_stopword(self):
    sids = sr.resolve(self.registry, "testing")
    self.assertEqual(sids, [])  # no signal -> no skills, not api-testing/graphql

def test_tech_token_pulls_tech_route(self):
    sids = sr.resolve(self.registry, "spring boot actuator exposed")
    self.assertTrue(any(s in sids for s in ("rce", "ssrf")))  # from tech_routes
```
- [ ] **Step 2: Run** `python scripts/test_skill_registry.py -v` → expect the four FAIL.
- [ ] **Step 3: Implement.** In `resolve()`: (a) subtract a `STOPWORDS` set (`testing, test, on, the, a, an, with, endpoint, app, the, for, in, of`) from the scenario tokens before fuzzy scoring; (b) fold `aliases` into the fuzzy token set (port from Runner); (c) add `match_tech_tokens` + `_merge_tech` + a `tech_routes` dict in `registry.json` (small, e.g. `spring`/`actuator`→`[ssrf, rce]`, `graphql`→`[graphql]`, `wordpress`→`[...]`), skip Runner's heavier `skills2`/`tech_hints` machinery. Keep exact-route and alias branches first.
- [ ] **Step 4: Run** tests → expect PASS; run full `python scripts/test_skill_registry.py` → all pass; `python scripts/skill_registry.py check` exit 0.
- [ ] **Step 5: Commit:** `git add scripts/skill_registry.py runtime/registry.json scripts/test_skill_registry.py && git commit -m "fix resolver: stopword filter, alias folding, tech routes"`.

---

### Task 5: Fix the scorer (impact signals score > 0)

**Files:**
- Modify: `learning_engine/scoring/signals.json`; Create: `learning_engine/scoring/test_scoring.py` (or extend existing engine test).

**Interfaces:**
- Produces: `score(signals)` where the six amplifier signals contribute a base weight AND their existing `BOOSTS` multiplier applies.

- [ ] **Step 1: Write failing test** `test_scoring.py`:
```python
from learning_engine.scoring.engine import score
def test_impact_amplifiers_score_above_zero():
    assert score({"cross_tenant": 1, "admin_bypass": 1})["score"] > 0.3
def test_amplifier_beats_cosmetic():
    assert score({"cross_tenant": 1})["score"] > score({"missing_security_headers": 1})["score"]
def test_boost_still_multiplies():
    m = score({"cross_tenant": 1})["matched"]
    assert m["cross_tenant"] > 0.15  # base 0.15 * (1 + 0.30 boost)
```
- [ ] **Step 2: Run** → expect FAIL (currently 0.0).
- [ ] **Step 3: Implement:** add to `signals.json` `weights`: `cross_tenant 0.15, admin_bypass 0.15, payment_impact 0.15, sensitive_data 0.12, state_changing 0.10, chainable 0.10`. No engine code change needed (boost already multiplies matched weight).
- [ ] **Step 4: Run** test → PASS; run `python scripts/test_runtime_contract.py` and the learning-engine tests → all pass.
- [ ] **Step 5: Commit:** `git add learning_engine/scoring && git commit -m "fix scorer: impact amplifiers now carry weight so boosts fire"`.

---

### Task 6: Register foundation skills + fix `--with-foundation`

**Files:**
- Modify: `runtime/registry.json` (register `master-bugbounty-rules`, `learning-engine-integration`; add `foundation` route), `scripts/skill_registry.py` (`resolve_with_options` prepends `foundation`, and foundation skills bypass the phase filter), `scripts/test_skill_registry.py`.

- [ ] **Step 1: Write failing test:**
```python
def test_foundation_prepended_and_survives_phase_filter(self):
    sids = sr.resolve_with_options(self.registry, "idor", mode="test", with_foundation=True)
    self.assertEqual(sids[:2], ["master-bugbounty-rules", "learning-engine-integration"])
```
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement:** register both skills (files already exist in `skills/`) with `phase: "foundation"`, severity `info`, aliases/tags; add `"foundation": ["master-bugbounty-rules","learning-engine-integration"]` route; in `resolve_with_options`, change `with_foundation` to prepend the `foundation` route, and exclude `phase == "foundation"` skills from the recon/exploit filter. Update `test_phases_and_severities_valid` allowed phases to include `"foundation"`.
- [ ] **Step 4: Run** tests → PASS; `check` exit 0.
- [ ] **Step 5: Commit:** `git add runtime/registry.json scripts/skill_registry.py scripts/test_skill_registry.py && git commit -m "register foundation skills; with-foundation prepends them and bypasses phase filter"`.

---

### Task 7: Resolve the doc contradictions

**Files:** Modify `memory/methodology.md`, `prioritization.md` (only the contradictory lines).

- [ ] **Step 1:** In `methodology.md` §4.4 replace "Stop at first confirmation; hand to validator." with "Confirm server-side, then run the chain board before moving on; hand validated chains to reporting." (aligns with AGENTS.md §6 / prioritization §15).
- [ ] **Step 2:** In `methodology.md` §5.2 replace the bare "confidence >= 0.8 for P1/P2" with a reference to the state machine: "P1/P2 require state VALIDATED (≥2 contexts) per AGENTS.md §10 / the learning-engine `STATE_CONFIDENCE` ladder, not a raw score." (removes the 0.8-vs-0.70 clash without code change).
- [ ] **Step 3:** Add a one-line note to `memory/FALSE_POSITIVE_DB.md` under "Signature-hash format": "Heuristic — body-length and substring are volatile on dynamic responses; a miss is not proof of novelty. Use alongside response-diff, not instead of it."
- [ ] **Step 4: Verify** by grep that the old phrases are gone and the new ones present.
- [ ] **Step 5: Commit:** `git add memory/methodology.md memory/FALSE_POSITIVE_DB.md && git commit -m "resolve stop-vs-chain and confidence-threshold contradictions; mark FP hash heuristic"`.

---

### Task 8: Consolidate the always-loaded core (the token diet)

**Files:** Modify `AGENTS.md`, `prioritization.md`, `runtime/opencode/ORCHESTRATION.md`, `agent-briefing.md` (regenerated), `runtime/opencode/agents/*.md`.

**Interfaces:** Produces the lazy-skill-loading rule consumed by Task 9's agent wiring.

- [ ] **Step 1:** Change the sub-agent skill-loading rule from "load ALL registered skills" to "load only the skills `skill_registry.py resolve` returns for the assigned task (plus the `foundation` route)" in: `ORCHESTRATION.md` §3 item 3, `prioritization.md` §4 spawning rules, and each `runtime/opencode/agents/*.md` that restates it.
- [ ] **Step 2:** Collapse the per-test reading chain: in `AGENTS.md` §4 and `agent-briefing.md` §11, change "read `memory/targets/<vuln>.md` → report-lessons → patterns → methodology" to "read `memory/targets/<vuln>.md` (now populated for ~85 classes); consult report-lessons/patterns only on a confirmed signal; methodology is the fallback when the class file is absent."
- [ ] **Step 3:** De-duplicate: in `prioritization.md` and `ORCHESTRATION.md`, replace blocks that restate AGENTS.md scope/FP/evidence rules verbatim with a one-line cite ("per AGENTS.md §N"). Keep each doc's unique content (prioritization = P1-P4 + trigger map; ORCHESTRATION = multi-agent spawn/flow).
- [ ] **Step 4: Verify token reduction:** `wc -w AGENTS.md prioritization.md runtime/opencode/ORCHESTRATION.md agent-briefing.md` total is ≥ 20% below the Task 1 baseline. Spot-check (grep) that scope-lock, FP-gate, evidence-standard rules each still appear (once).
- [ ] **Step 5:** Regenerate briefing if hand-edited sections overlap generated ones: `python scripts/update_steps.py learn`; confirm `runtime_preflight` exit 0.
- [ ] **Step 6: Commit:** `git add AGENTS.md prioritization.md runtime agent-briefing.md && git commit -m "consolidate core docs: lazy per-task skill loading, collapsed reading chain, de-duplicated rules"`.

---

### Task 9: Wire the new skills into the opencode agents/commands

**Files:** Modify `runtime/opencode/agents/*.md` (skill declarations), `.opencode/commands/*.md` if a new surface warrants it.

**Interfaces:** Consumes registered skills (Task 3) + lazy-loading rule (Task 8).

- [ ] **Step 1:** For each collection/exploit agent in `runtime/opencode/agents/`, update its declared `skills` list so new owned classes are reachable (e.g. the exploit/hunter/validator agents gain `xxe`, `cors`, `http-smuggling`, `rce`, `llm-ai`, `cache-poison`; `understand`/`recon` unchanged unless relevant). Agent↔registry drift fails `check`, so every declared skill must be a registered id.
- [ ] **Step 2:** If the workflow skills (`chain-board`, `vector-bank`, etc.) imply a command surface, add/extend the matching `.opencode/commands/*.md` route; otherwise leave commands as-is.
- [ ] **Step 3: Verify:** `python scripts/skill_registry.py check` exit 0 (catches agent/skill drift); `python scripts/runtime_preflight.py` exit 0; full test suite green.
- [ ] **Step 4: Commit:** `git add runtime/opencode .opencode && git commit -m "wire imported skills into opencode agents/commands"`.

---

### Task 10: Final verification, briefing, amendment log

**Files:** Modify `memory/CONTEXT_LEDGER.md` (amendment + decision rows only — never the scope table).

- [ ] **Step 1:** Full green gate: `python -m pytest -q` (or run every `scripts/test_*.py`), `python scripts/skill_registry.py check`, `python scripts/runtime_preflight.py` — all exit 0.
- [ ] **Step 2:** Confirm final boot-token total vs Task 1 baseline (report the delta) and final skill count (`skill_registry.py list --section skills | wc -l`).
- [ ] **Step 3:** Append to `CONTEXT_LEDGER.md` **Decisions** + a Sessions row: the amendment (date, reason: "import Runner knowledge + consolidate/fix, owner-authorized"), per the AGENTS.md Amendment clause. Do not touch the Scope table.
- [ ] **Step 4: Commit:** `git add memory/CONTEXT_LEDGER.md && git commit -m "log amendment: knowledge merge + consolidation complete"`.
- [ ] **Step 5:** Report to owner: before/after boot tokens, skill count, corpus count, tests green.
