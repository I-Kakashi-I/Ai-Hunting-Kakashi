# Inconsistent Authorization Allows Glossary Terminology Flag Updates Without "glossary.edit"

- source: `hackerone`
- date: 2026-12-02

**source:** hackerone
**date:** 2026-12-02
**url:** https://hackerone.com/reports/4162843
**entry point:** Weblate source context endpoint for glossary units (terminology flag)
**precondition:** authenticated user with source.edit permission, without glossary.edit permission
**trust boundary:** source.edit (edit source strings) vs glossary.edit (manage glossary terminology flags)
**bypass:** the source context endpoint accepts terminology-flag changes from a user holding only source.edit, while the dedicated flag-editing path correctly returns 403 for the same user — the permission check exists on one route and is missing on the alternate route to the same object
**proof method:** disclosed HackerOne report to Weblate, severity Medium, reporter 4upasta; reproduced on a development revision and confirmed by persisted metadata changes; resolved
**fp trap:** the report itself notes the intended glossary-flag permission policy remains unclear — treat this as an authorization inconsistency / BFLA pattern, not a proven privilege escalation, until the policy is confirmed; the value is the pattern (same object, two routes, different checks), not the flag itself
**chain opportunity:** inconsistent authorization -> test every alternate route to a privileged object with the lower permission: context endpoints, bulk/edit APIs, import flows and "edit via parent object" paths routinely skip the check the dedicated path enforces
**tags:** broken-access-control, authz-bypass, bfla, hackerone-hacktivity
