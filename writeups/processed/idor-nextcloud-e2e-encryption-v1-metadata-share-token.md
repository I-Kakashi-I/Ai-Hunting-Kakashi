# end_to_end_encryption: v1 metadata read accepts a share token for any file ID the owner owns

- source: `hackerone`
- date: 2026-12-05

**source:** hackerone
**date:** 2026-12-05
**url:** https://hackerone.com/reports/4084889
**entry point:** end_to_end_encryption v1 metadata read endpoint, reached with a public upload link's share token
**precondition:** attacker holds any public upload link (share token) for the victim account; knows or enumerates a target file ID owned by that account
**trust boundary:** one shared file's token vs all files owned by the sharing account
**bypass:** the v1 metadata read accepts the share token for any file ID the owner owns, skipping the v2 share-binding and password checks that tie a token to the specific shared file
**proof method:** disclosed HackerOne report by jakubk, resolved, severity Low (3.5); weakness IDOR, no CVE, no bounty
**fp trap:** low severity is scoped to metadata only (encryption metadata, not file content) and requires a valid share token for the owner account — confirm the token is not bound to the requested file ID in v1 before claiming it, and compare against the v2 read which correctly enforces binding
**chain opportunity:** share token for one upload link -> E2EE metadata of any file the owner owns; hunt pattern: when an API has v1/v2 versions, diff their authorization checks — the older version often lacks the binding the newer one added
**tags:** idor, nextcloud, e2e-encryption, hackerone-hacktivity
