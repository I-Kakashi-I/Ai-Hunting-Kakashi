# Tech Lessons — cross-target, per-technology

> Cross-target lessons keyed by technology (NOT by target). When a technique
> works (or fails) against a tech on any target, add a row — the idea matcher
> attaches matching lessons to every future idea on that tech.
>
> Format (pipe table, tech-token = the inventory `tech` product name lowercase):
>
> | tech | lesson | source | date |

| tech | lesson | source | date |
|------|--------|--------|------|
| grafana | datasource-proxy may lack write-RBAC: viewer role reached POST/PUT/DELETE on proxied Loki rules — always test proxy paths with write verbs at every role | aiven hunt (duped, N/A'd) | 2026-11-16 |
| django | ORM raw-fragment SQLi lives in custom QuerySet.raw / extra() calls — grep target-specific params feeding .extra()/.raw() patterns; CVE-2024-42005 family | writeup corpus | 2026-11-10 |
| mysql | time-based blind via SLEEP works only where stacked queries allowed — prefer boolean/error differential first on prepared-statement stacks | writeup corpus | 2026-11-10 |
| react | prototype pollution via ?__proto__ in query params reaches merge() sinks server-side on Node backends — probe JSON merge endpoints with __proto__ keys | writeup corpus | 2026-11-10 |
| wordpress | plugin slug enumeration via /wp-content/plugins/<slug>/ 403-vs-404 differential is reliable before any CVE lookup | writeup corpus | 2026-11-10 |
