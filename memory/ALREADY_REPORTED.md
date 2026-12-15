# Already Reported Ledger

> Cross-hunt dedup ledger. Before submitting ANY finding, check this file.
> Format: program → target → class → variant summary → status → date.
>
> If a new finding matches an existing entry (same class + similar variant surface
> at the same program), evaluate whether it's a **distinct variant** worth reporting
> or a **duplicate/near-duplicate** that should be merged or downgraded.

## Dedup Rules

| Condition | Action |
|---|---|
| Same program + same vuln class + same parameter/surface pattern → **near-duplicate**. Report only if impact or chain is meaningfully different. |
| Same program + same vuln class + different surface but same root cause (e.g. CSRF token missing on `/api/*` for every endpoint) → **family finding**. One report covering all, note the family. |
| Same class at different programs → usually **distinct findings** unless same root exploit (e.g. same JWT alg:none on same library version). Check `notes/program-intel.md` for stack overlap. |
| Same target, different subdomain, same class → depends on scope. Same wildcard → one finding. Different wildcard programs → two findings. |

<!-- Add entries like this:
### <program> (<platform>) — <target>
- **Class**: XSS
- **Variant**: Reflected in `?q=` search param, stored in profile bio field
- **Impact**: Stored XSS → cookie theft via `document.cookie` exfil
- **Status**: accepted | duplicate | duplicate-close | info-close | rejected
- **File date**: 2026-11-XX
- **Notes**: Any variant details that distinguish from future reports
-->
