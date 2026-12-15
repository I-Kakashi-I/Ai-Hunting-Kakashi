# Out-of-Scope / Always-Rejected Filters

> Per-program "always rejected" patterns compiled from triage feedback and program policy.
> Before filing, check your program's row — if your finding matches a filter, auto-downgrade
> to INFORMATIONAL or OOS unless a distinct chain is proven.
>
> Format per entry:
> - **Program**: Name + platform
> - **Filter**: Description of the rejected pattern
> - **Why**: Program's reasoning or triager behavior
> - **Exception**: Conditions where it still pays (if any)
> - **Confidence**: How reliable the filter is (high = confirmed 3+ times)

---

<!-- Add entries like this:

## <program>.com (platform)
- **Filter**: Missing security headers with no demonstrated exploit
  - **Why**: "Informational only per our policy"
  - **Exception**: Pays if chained into a working exploit (e.g. CSP bypass → stored XSS)
  - **Confidence**: high
-->

## Filter Update Protocol

After any triage outcome (accepted, duplicate, OOS, rejected), run:
```
python scripts/report_after_triage.py <finding_id> <verdict> [--program "name"]
```

Or manually append to the appropriate program's section above. Always include:
- The specific pattern rejected (not just "XSS")
- Why it was rejected (policy quote or triager comment)
- Any exception conditions noted
- Confidence level based on how many times confirmed
