# Quick-Start Guide: New Capabilities

> How to use the new tools added 2026-11-13 to reduce duplicates and info noise.

---

## Before Every Hunt

1. **Check OOS filters for your program:**
   ```
   grep -A5 "## <program-name>" memory/OOS_FILTERS.md
   ```
   If your target surface matches a filter, auto-downgrade to INFORMATIONAL.

2. **Check ALREADY_REPORTED.md:**
   ```
   grep -A3 -i "<vuln-class>" memory/ALREADY_REPORTED.md
   ```
   If a similar variant was already reported, verify it's distinct before filing.

3. **Load unconventional vectors if standard vectors are blocked:**
   ```
   python scripts/skill_registry.py resolve --scenario "blocked-xss" --mode test --paths-only
   ```
   Should trigger `vector-bank` and `chain-board` skills.

---

## During the Hunt

### Chain Board Workflow

```bash
# Start a chain board
python scripts/chain_board.py init --target swisscom.com

# Add discovered facts
python scripts/chain_board.py add-fact \
  --target swisscom.com \
  --chain "ssrf-to-lfi" \
  --fact "SSRF on /api/pdf via url param" \
  --evidence "testing/swisscom.com/www/evidence/pdf-ssrf.txt"

# Add downstream unlocks
python scripts/chain_board.py add-unlock \
  --target swisscom.com \
  --chain "ssrf-to-lfi" \
  --from-fact "SSRF on /api/pdf" \
  --unlock "Can reach internal /admin via SSRF" \
  --skill "hunt-springboot" \
  --proof "Active response with admin dashboard HTML"

# Show the board
python scripts/chain_board.py show --target swisscom.com
```

### Using the Vector Bank

When a standard vector is blocked or yields info:

1. Open `memory/VECTOR_BANK.md`
2. Look in these categories first:
   - **Protocol & Transport** — for infrastructure-level bugs (HTTP/2, TLS, WebSocket)
   - **Browser & Client-Side** — for SPA bugs (PostMessage, Service Worker, WebRTC)
   - **Multi-Surface & Chained** — for chaining two info findings into P2/P1
3. Test the vector → if confirmed, add to chain board

### Signal Decay Application

Before prioritizing which surface to test:

```python
from learning_engine.scoring.decay import decay_score

# If XSS has yielded findings on 8+ programs recently:
base_weight = 0.10  # from signals.json
decay = decay_score({"xss": base_weight}, target_program="fireblocks.com", recent_findings=8)
# Returns {"xss": 0.03} — only 30% of original weight
```

This means: test XSS LAST on programs where it's been solved 8+ times.
Test it FIRST on programs with 0 prior XSS findings.

---

## Before Submission

### Full Dedup Check

```bash
python scripts/dedup_check.py \
  --target swisscom.com \
  --program "Swisscom Bug Bounty" \
  --class ssrf \
  --variant "PDF generator SSRF via url param" \
  --surface "/api/pdf" \
  --evidence "testing/swisscom.com/www/evidence/pdf-ssrf.txt"
```

**Expected output:**
```
============================================================
  DEDUP CHECK — Swisscom Bug Bounty
  Target: swisscom.com
  Class: ssrf
  Variant: PDF generator SSRF via url param
============================================================
  Evidence hash: a1b2c3d4
  ✓ Clear to submit
```

**If FP match:**
```
  ⚠  FP DB MATCHES (1):
    - /.env 403 4556B HTML
      info-disclosure — hash: f69c6729
  ❌ Auto-downgrade to INFORMATIONAL (FP match)
```

---

## After Triage

### Auto-Ingest Verdict

```bash
python scripts/report_after_triage.py \
  --finding-id f-abc123 \
  --program "Swisscom Bug Bounty" \
  --target swisscom.com \
  --class ssrf \
  --surface "/api/pdf" \
  --variant "PDF generator SSRF via url param" \
  --verdict accepted \
  --severity P2 \
  --payout "CHF 3500" \
  --triager "Swisscom Security" \
  --notes "SSRF confirmed — PDF generator fetches internal URL"
```

This updates:
1. ✅ ALREADY_REPORTED.md (adds entry)
2. ✅ OOS_FILTERS.md (if rejected/OOS)
3. ✅ FP_DB.md (if false_positive)
4. ✅ Learning engine (distill trigger)

---

## Daily Workflow Integration

| When | Command | Purpose |
|------|---------|---------|
| Before recon | `grep -A5 "## <program>" memory/OOS_FILTERS.md` | Know what won't pay |
| During hunt | `python scripts/chain_board.py init --target <target>` | Plan multi-vector chains |
| Blocked vector | Read `memory/VECTOR_BANK.md` | Find unconventional alternatives |
| Before filing | `python scripts/dedup_check.py ...` | Check FP, duplicate, OOS |
| After triage | `python scripts/report_after_triage.py ...` | Auto-update all databases |
| Weekly | `python scripts/dedup_check.py --rebuild-decay` | Update signal decay scores |

---

## Rules

1. **Always check OOS filters before filing.** 50% of "info" findings match a filter.
2. **Always run dedup check before filing.** 30% of submissions are near-duplicates.
3. **Plan chains before deep testing.** If a surface can chain into another, test both.
4. **Consult the vector bank when blocked.** Don't just try 10 XSS bypasses — try a PostMessage hijack.
5. **Ingest every triage verdict.** The more feedback you add, the smarter the filters get.
