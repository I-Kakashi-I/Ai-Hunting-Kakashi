# PROPOSED AGENTS.md Amendment — Hunting Pipeline (§15 + §3/§4 notes)

> STATUS: DRAFT — requires human approval per AGENTS.md Amendment clause.
> Not applied. If approved, integrate the lines below into AGENTS.md and log
> the change (date + reason) in memory/CONTEXT_LEDGER.md.

## Proposed §15 addition (Hunting Flow)

- **Pipeline-mandated flow:** every hunt runs `scripts/hunt_flow.py --target <root>`
  at BOOT (fast pass) and after every scan batch (full pass). The idea backlog
  (`testing/<root>/backlog.json`) is the working order; `idea_matrix.py next`
  drives what gets tested next. Recon launches via `recon_launch.py` (VPS tmux
  battery) — manual one-off scanner invocations only for targeted follow-ups.
- **Scope gate (extends §3):** only hosts passing `inventory.py` scope tagging
  (scope.json rules; default: exact-root descendants) receive ideas. Out-of-scope
  discoveries are logged but never generate work items.
- **Lead discipline (extends §6/§10):** every observation without a matching
  backlog idea is registered via `lead-add` (never silently dropped) and worked
  with any vector. A working vector is `lead-promote`d with `--save-rule`,
  backfilling `runtime/idea_rules.json` — the rulebase self-expands with every
  confirmed technique.
- **Dupe discipline (extends §7):** textbook vulnerability classes on program
  surfaces are DUPE-RISK flagged at idea-generation time; the disclosed-reports
  precheck (`dupe_precheck.py` + manual hacktivity query) runs before effort is
  invested. Speed-to-submit beats polish for day-one dupe classes (3 documented
  dupe burns: PubNub files-XSS, Aiven $ref SSRF, Anduril Algolia key).

## Proposed §13 addition (Workspace Rules)

- Pipeline artifacts are first-class workspace citizens: `inventory.json`,
  `backlog.json`, `IDEAS.md`, `CHANGELOG.md`, `dupe-precheck.md`,
  `scope.json`, `cve_cache.json` live at `testing/<root>/` root (not in
  subdomain folders — they are per-target, not per-surface).

## Reason

Three duplicate losses in two weeks came from unstructured hunting: knowledge
existed across skills/writeups/ledgers but nothing cross-referenced it at the
moment of prioritization. The pipeline makes the cross-reference mechanical:
scope gate, dupe flags, FP traps, burned lanes, and intel matching all happen
before a single payload is sent. Amendment drafted 2026-11-25.
