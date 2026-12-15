# Critical broken access control: API-only delegated admin can enumerate all Team Folders and grant access to arbitrary groups

- source: `hackerone`
- date: 2026-12-04

**source:** hackerone
**date:** 2026-12-04
**url:** https://hackerone.com/reports/3674940
**entry point:** Team Folders API/REST endpoints used by workspace-app delegated administrators
**precondition:** workspace app installed; attacker holds an API/REST-only delegated admin role with advanced permissions on at least one folder
**trust boundary:** a delegated admin scoped to specific folders vs all Team Folders and arbitrary groups
**bypass:** the API layer validated that the caller held the delegated administrator role but never checked that the target folder was within the caller's assigned advanced-permission scope; folder IDs were predictable through auto-increment sequencing, so all Team Folders could be enumerated and the attacker's own group mass-assigned to any of them through an unprotected endpoint
**proof method:** disclosed HackerOne report to Nextcloud, severity Critical, bounty awarded; CVE-2026-77169 (CVSS 6.5), GHSA-v94x-5qwj-fqpj; fixed in patched group_folders/workspace releases
**fp trap:** a delegated admin is already a privileged role, so do not confuse this with full-admin access — the bug is scope escape inside a deliberately limited role; test with a delegated admin that has advanced permissions on exactly one folder, then try the others; predictable sequential IDs are the enumeration primitive, not the vulnerability itself
**chain opportunity:** delegated admin -> enumerate all folders via sequential IDs -> grant own group access -> read/modify sensitive team files; same API-vs-UI authorization gap pattern as other broken-access-control findings — always test the API route directly even when the UI hides the object
**tags:** broken-access-control, authz-bypass, bfla, nextcloud, hackerone-hacktivity
