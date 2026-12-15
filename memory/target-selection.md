# Target Selection & Program Intake

> Loaded BEFORE any hunt that starts without an explicit target, or whenever
> the operator asks to "pick a target", "find a program", or "get into X's
> private program". This is BOOT-0: no hunt exists until a target is locked.

## 0. Trigger conditions

| Trigger | What we do |
|---|---|
| User gives explicit target | Skip this file. Lock scope, bootstrap, hunt. |
| User says "pick a target" / no target given | Follow §1 (collect candidates) → §2 (rank) → present top 3 with data → user confirms → lock scope. |
| User names a company that has no *public* program | Follow §3 (private-program intake). |
| User asks to be added to a private program | Follow §3. |
| Company has no bug-bounty program at all | Follow §4 (external / VDP path). Restrictive — no testing without policy or written authorization. |

## 1. Candidate sources (pick from any platform)

Platform matrix — where to look, in priority order:

| # | Source | Access model | Why check it |
|---|--------|--------------|--------------|
| 1 | **HackerOne** (hackerone.com/directory/programs) |Public + invite-only private | Largest corpus; disclosed reports = free intel (§2 criteria). |
| 2 | **Bugcrowd** (bugcrowd.com/programs) | Public + private ("Invitations" tab) | Strong in-app scope docs; VRT severity rubric; VIP/NextGen crowds for private gigs. |
| 3 | **Intigriti** (intigriti.com/researchers) | Public + private, researcher **tiers** | EU-heavy targets; top tiers get more invites. |
| 4 | **YesWeHack** (yeswehack.com/programs) | Public + private | EU/Asia coverage; livestreamed live-hunt events = announced programs. |
| 5 | **Immunefi** (immunefi.com/bug-bounty) | Public (crypto/web3) | Only if skill set matches (solidity / DeFi). |
| 6 | **huntr.dev** (huntr.com) | Open (OSS packages) | Zero standing requirement; good off-platform practice. |
| 7 | **Vendor-direct VRPs — ANY vendor** (big tech: Google/Apple/Microsoft/Meta; and hundreds of mid-tier companies running their own program outside platforms) | self-contained | Bigger ceilings + smaller crowds than platform programs, IF found. Discovery + validation = §1A below. Never dismiss a candidate for "not being a known name". |
| 8 | **VDP via security.txt** / ISE-VDP-DB / FireBounty (firebounty.com) | disclosure-only → sometimes bounty | Fallback when all above fail. |

Candidate aggregation workflow:

1. On each platform, enumerate programs matching the operator's ask (or all
   big-4 if none). Use the platform API/web where available — no scraping
   against ToS; manual read is fine.
2. Pull per program: in-scope assets, out-of-scope list, severity table,
   **payout stats (avg payout, bounties paid last 90–180d for H1/BC)**,
   disclosure policy, triage responsiveness (median first response, resolved %),
   last program update date, researcher count, whether scope overlaps domains
   we already have recon/notes on (`testing/`).
3. Record everything in a `testing/<root-domain>/notes/program-intel.md`
   candidate matrix. This file survives across sessions and feeds re-picking.

## 1A. Discovering valid EXTERNAL programs (any vendor, not just the famous ones)

A vendor-direct program is anything hosted on the company's own domain or
infrastructure, outside the big-4 platforms. Mid-tier and niche companies run
these constantly and get 10–50x less traffic than anything on HackerOne.
Treat them as Mode B candidates of equal rank — never bias toward Google/Meta
just because they're loud.

### Discovery channels (run the sweep, in order of yield)

1. **security.txt sweep** — `https://<domain>/.well-known/security.txt`
   on ANY candidate domain. Watch for `Policy:`, `Contact:`, `Hiring:`,
   `Expires:` fields. A Policy URL = a program. Expired policy = stale.
2. **FireBounty** (firebounty.com) — aggregates vendor-direct programs alongside
   platform programs; filter non-platform listings.
3. **Google dorks** (batch these per vendor + per sector):
   - `site:<company-domain> "vulnerability disclosure"`
   - `site:<company-domain> "responsible disclosure" OR "bug bounty"`
   - `inurl:/security "bug bounty" filetype:pdf` (some publish program PDFs)
   - `"<company>" "bug bounty" -site:hackerone.com -site:bugcrowd.com`
4. **GitHub curated lists** — "awesome-bug-bounty"-style repos aggregating
   live external programs; also `EdOverflow/securitytxt` corpus.
5. **Wayback Machine** — check if a vendor *used to* run a program but dropped
   it (the old program page often still lists assets + contacts that remain
   valid paths via security.txt anyway — cross-check current policy first).
6. **Press/news** — companies announce VRPs with press releases; searching
   `<company> announces security bug bounty` catches the last 24 months.
7. **Sector sweeps** (when no specific vendor is in mind):
   ride-hailing, fintech, gaming, ISP/telco, logistics, e-commerce, AI/SaaS
   mid-caps — pick a sector, run dork #3–4 across it, harvest domains.
8. **security.txt extension on the attacker side** — run it across a
   wildcard subdomain list (from passive recon) — a live Policy/Contact on a
   forgotten subdomain is usually a program the vendor still honors.

### Validation checklist (ALL must pass — a failing item kills the candidate)

- [ ] Live policy/program page (real URL, not a 404 redirect to marketing).
- [ ] **Explicit scope listing** (domains/apps/IP ranges — not "everything we own").
- [ ] Terms: reward table (bounty) OR clear VDP terms (disclosure-only, HoF).
- [ ] Safe-harbor language ("good-faith research" / "no legal action" clause).
- [ ] Contact channel is OPERATIONAL — recent acknowledgments, disclosed fixes, or
    CVEs from other researchers within ~12 months (stale inbox = report goes
    nowhere).
- [ ] Payout evidence if bounty: hall-of-fame page, prior CVEs, bounty list,
    public acknowledgments — at least one verifiable occurrence.
- [ ] NOT a defunct/trap program: wayback + page `last updated` sanity check.
- [ ] Not requiring platform signup alone as its only intake mechanism
    (that's just a platform program wearing external clothes → route to §1
    matrix instead).

A program that passes validation = full candidate → feed into §2 scorecard
(same gates, same ranking, no special pleading either way).

## 2. How WE pick (scoring, not vibes)

Rank candidates with this scorecard. A program that fails any HARD gate is
rejected outright — no exceptions (aligns with `master-bugbounty-rules`):

**Hard gates (reject if any fails):**
- [ ] Testing authorization exists (public program page IS the contract; private = need invite in-hand — see §3).
- [ ] Operator skill fit ≥ 50% (auth/logic/BAC/API/GraphQL/LLM + our strengths).
- [ ] Known-paying or credible (Immunefi escrow or big-4 platform hosting — no copycat/abandoned programs).
- [ ] Not in our FP-heavy / always-rejected territory (e.g., subdomains of a vendor already tested and exhausted — check `memory/CONTEXT_LEDGER.md` scope table FIRST, dedupe).

**Scored gates (0–5 each, keep top 3):**
| Factor | What good looks like |
|---|---|
| Payout-per-effort | High max AND *reachable* high avg (H1/BC stats), fresh currency. |
| Scope breadth | Wildcards or many assets = more selecting room. NOTE: more scope ≠ more finds — BAC-friendly scope is what matters. |
| Disclosure posture | Discloses reports = we can mine write-ups = easier recon + triage calibration. |
| Program freshness | Created < 12 months ago → surface is unfarmed. Program with 2000+ resolved reports → surface is heavily picked over; norms still let you skip known dups faster but harder to stand out. |
| Triage responsiveness | Median < 3d first response, high resolution rate (triage eats reports on slow programs). |
| OOS list strictness | Lax OOS list = more attack surface legally reachable; lists banning ALL auth-scoped/rate-limit/PR-intel findings = hard mode. Filters: if OOS mutes entire classes of HIGH bugs (e.g., "rate limits OOS"), factor it in — don't blacklist silently. |
| Overlap with existing recon | Domains we already have `testing/` notes on = cold-start savings. |
| Asset count vs researcher count | (>4 assets) vs (>200 researchers) = best ratio room. |

Two hard picks the operator gets to make (ask, never assume):
1. **Payout bias vs. learning/hall-of-fame-only** (VDP crews like US state
   governments/Police clients sometimes have HoF-only programs).
2. **Crowd tolerance** — mega programs (Google/Microsoft) vs
   medium-crowd sweet spot (top-3 from exact match in scorecard). Default:
   1 mega (safe long-term calendar pacing) + 2 medium (active hunt now).

## 3. Private-program intake (how to get an INVITE)

Private programs gate by invitation only. Ranking of how invites happen, from
most implementable to most opportunistic — and HOW we execute each:

### 3.1 Same-vendor public-program signal (highest conversion)
Vendors often have a public VDP or *lower* tier public program and a private
'live' BBP. Path:
1. Find the vendor's public presence on the SAME platform (or via FireBounty /
   security.txt): public VDP, but not in the BBP we want.
2. Submit **1–2 highquality, low-risk findings** into the vendor's public
   surface. Triage loves that; vendors invite private programs based on
   submitted signal more than raw reputation number.
3. Document the invite progression. On H1, once triaged + bounty, the vendor's
   private program invite frequently lands reachable via "activity feed" of the
   same vendor.

### 3.2 Direct contact (works, cold)
Find the vendor's security contact via:
- `/.well-known/security.txt` on their primary domain (Contact/FB fields).
- Splitting vendor security team 2–5 people via LinkedIn → personal is better
  than generic security@box, but **ask, don't imply**: "I'm a security
  researcher ([platform profile URL]), interested in your private BBP, may I
  request an invitation?" Include: real platform profile with match discipline
  (disclosed reports), no resume-fluff.
- Add: "I will respect all program rules" — zero quid-pro-quo language.
- NEVER pretend to have a vuln in-hand to bait an invite (that's lying under
  disclosure norms — FP-gate rejects evidence-free claims; same rule).

### 3.3 Platform-native request channels
- **Bugcrowd**: private programs surface in "Invitations". Elite/major tiers +
  profile completeness feed eligibility. Our job: keep profile ≥ "Major"
  tier-equivalent + monitor Invitations tab weekly (note in `MINDMAP.md`).
- **HackerOne**: invites are vendor-driven. Signal math: H1 rep ≥ ~200 +
  disclosed quality reports + proactive profile (skills/tags) raises invite
  hit-rate BEST. No "apply" button exists — vendor-initiated only.
- **Intigriti / YesWeHack**: verified identity + tier ladder unlock more
  privates over time. Intigriti "possible private" list updates monthly.
- Use each platform's support/messaging to express interest ONLY when a
  program explicitly invites contact (rare). Otherwise silence.

### 3.4 Social/event channels (fast for newly-launched programs)
- Twitter/X: follow program handles + researchers who post new-program
  screenshots. Hashtag sweep `#bugbounty #BBP` — youngster launches ARE
  announced. (Use `xurl` skill if wired.)
- Live-hunt events: YesWeHack Live Hacking Events, H1 HackDays, BC events —
  participation (even as attendee) = often the invite itself.
- Community (Discord/Slack of the platform, e.g. HackerOne community server):
  researchers trade "looking for researchers on X" vendor messages.
- **Company careers page** mentions "responsible disclosure" → email that
  contact directly, same script as §3.2.
- **Google-dork sweep for published invite protocols (validated 2026-11-05):**
  batch queries like `"request an invite" "private bug bounty"`,
  `"to request an invite" "HackerOne" OR "Bugcrowd"`,
  `"hosted on Bugcrowd" "request"`, `inurl:security "private program" "bounty"`,
  `filetype:txt inurl:security.txt "Bugcrowd"|"HackerOne"`. Many vendors
  publish an exact email + subject-line protocol for private-program invites
  (e.g.,約 dbt Labs, Verkada, Ripple, WalkMe, LVT, Nylas) — email ask with
  protocol followed exactly = highest-conversion direct channel. Working list
  maintained in `testing/_candidates/bugcrowd-private-invites/notes/program-intel.md`.

### 3.5 What NEVER gets us an invite (and is off-limits)
- Fake accounts / vendor-impersonation ("I'm from your infosec team").
- Payload-bombing the vendor with unsupported "urgent vuln" claims.
- Any paid follow-up or testing on the vendor's assets BEFORE the invite is confirmed — no "recon
  while we wait" (that IS testing; scope lock at §2 fails).
- Paid invite-brokering / purchased accounts — platform ToS violation +
  master rules reject it.

### 3.6 Ledger + authorization trail
An invitation email / program page view in-account **is the authorization
document**. On award:
1. Screenshot/archive the invite + program scope page (`testing/<root>/notes/program-intel.md`).
2. Add scope row to `memory/CONTEXT_LEDGER.md` → Authorized by = platform + program id.
3. Bootstrap note documents that it's private: format "private program, invite granted YYYY-MM-DD" + no disclosure language flag.

### 3.7 Active invite-campaign interaction (trigger: "make <vendor/platform> send me an invite")

An ordered, interactive loop — user checkpoint at every gate. One campaign
at a time, max 3 concurrent campaigns, max 1 outreach per channel per vendor
per 2 weeks (spam kills every future invite from that domain).

**Step 0 — Scope the campaign (user checkpoint).**
Ask via visible prompt: which vendor(s), which platform(s) (H1 / Bugcrowd /
other), any deadline pressure. Output a one-line campaign record in the
ledger + `testing/<vendor>_invite-campaign/notes/program-intel.md` (if a
vendor is named) — private-program work is STILL workspace work.

**Step 1 — Positioning audit (the actual "make them want to invite me").**
Facts over persuasion — vendors invite signal, not requests:
- **HackerOne:** verify researcher profile completeness (real name, skill tags
  matching the vendor's tech stack, disclosed reports visible in Hacktivity)
  → check current reputation/signal vs. the vendor's known invite bar
  (vendors typically pull invites from researchers with quality public work;
  raw rep number matters less than same-stack disclosed findings).
  If profile is thin → propose 2–3 quick public-surface wins (§3.1) BEFORE
  any outreach. Report the audit as a gap table to the user.
- **Bugcrowd:** audit against documented **CrowdMatch** criteria: valid
  reports in the last 90 days, all-time accuracy rate, profile skills +
  identity verification, geography/stage gates. Score our profile against
  each criterion; propose the exact fixes (e.g., "need ≥1 valid report this
  quarter → hunt <public program X> this week").
- Output: gap table + cheapest path to close each gap. User approves the fix
  list; agent executes what's in-workspace (profile edits are the user's, we
  prep the content).

**Step 2 — Invite-vector matrix (recon, no contact yet).**
For each vendor map which of §3.1–3.4 paths apply, ranked by realistic
conversion odds: public program present? (§3.1 available) / security contact
live? (§3.2) / platform-native channel exists? (§3.3) / social or event door?
(§3.4). Output the matrix; user picks the top vector(s).

**Step 3 — Draft-and-gate outreach.**
Agent drafts ONLY; user sends unless the user explicitly authorizes sending
via a named skill/channel (never implied). Draft requirements:
- ≤150 words, real platform profile linked, one factual credibility sentence
  (disclosed findings in matching stack), zero quid-pro-quo language,
  explicit rule-respect commitment, single clear ask ("may I request an
  invitation").
- Channel order: security contact email from security.txt → program's
  public-program note/support ticket → LinkedIn to a named security team
  member → social. One channel at a time; wait ≥2 weeks before the next.
- Never claim an in-hand vuln to bait the invite (§3.2 rule unchanged).

**Step 4 — The parallel quality lever (the higher-conversion path).**
While outreach waits, actively hunt the vendor's brightest PUBLIC surface
(same platform) and submit 1+ quality finding — vendors on H1/BC watch their
own public feed for invite-worthy researchers. This is the play that makes
the target send the invite on their own initiative; treat it as Step 3's
dominant alternative whenever the vendor HAS a public program.

**Step 5 — Poll, log, repeat.**
Weekly check of the platform invitations/invites tab (H1 / Bugcrowd) + inbox
for replies; log every check and every response in the ledger. Meh-cycle
length: 2–4 weeks typical vendor response time.

**Step 6 — Escalate or rotate.**
Zero movement after 2 full cycles → drop one rung down the ladder
(outreach → platform community/events → same-stack different vendor) and ask
the user which rotation they want. Never re-send the same vendor message
twice.

**Step 7 — Award handling.**
Invite lands → §3.6 (archive invite + scope page, ledger scope row,
bootstrap note with "private program, invite granted <date>"), then normal
BOOT.

## 4. External targets: split by program status

### 4a. Valid external program exists (validated via §1A)
Treat exactly like a platform program: the program page IS the authorization.
Full hunt flow allowed within its stated scope and terms — submit via its
contact channel per the policy. No special restrictions beyond the program's
own rules and the standard `master-bugbounty-rules` surface hygiene.

### 4b. VDP on file (disclosure-only, no bounty)
Test ONLY what the VDP explicitly authorizes (usually: reports only,
non-invasive; NO active fuzzing; no authenticated testing other than
user-owned accounts; OOB limited to operator-provided endpoint). Relate
findings to their policy — nothing extra.

### 4c. NO program at all (no BBP, no VDP)
- **Default: NO testing of any kind.** We don't touch roots without a floor
  rule from `security.txt` Contact or an explicitly provided operator chain.
- We may hand the operator a shortlist of "here's why company X looks
  hunt-worthy + draft contact email" — the operator makes the approach
  (LinkedIn, careers page, conference) and documents written authorization.
  Agent never contacts the vendor directly on the operator's behalf without
  explicit instruction.
- **Never fallback to "it's internet-reachable" logic.** Internet-reachable is
  not authorization. Aligned: `master-bugbounty-rules`.

## 5. Feeding the pipeline

Picked target ≠ skips BOOT. Immediately after user confirms the pick:
1. Fill scope row in `memory/CONTEXT_LEDGER.md` (always).
2. Follow normal `AGENTS.md` §15 BOOT — preflight, bootstrap note, READY TO HUNT.
3. Set `MINDMAP.md` header with platform, program URL, exploit-side stats (payout
   table) for report-triage calibration later.
4. Log §1 candidate matrix path in the ledger (ops). Do NOT re-pick from scratch
   next session: reuse the candidate matrix unless scope changed.
