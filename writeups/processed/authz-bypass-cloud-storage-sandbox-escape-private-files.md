# How I Escaped a Cloud Storage Sandbox and Accessed Private Files

- source: `medium`
- date: 2026-11-29

**source:** medium
**date:** 2026-11-29
**url:** https://medium.com/@hikmatnoun14/how-i-escaped-a-cloud-storage-sandbox-and-accessed-private-files-e0104d405f47
**entry point:** cloud storage platform public API — file-listing endpoint used by a restricted third-party app sandboxed to its own folder (platform name redacted)
**precondition:** restricted OAuth app authorized by the victim (initial consent only, no extra permissions or token)
**trust boundary:** app sandbox folder vs the user's full private storage
**bypass:** namespace restriction enforced when the storage location is given via HTTP header (`400 Bad Request`) but NOT when the same location is expressed in the request body (`200 OK`) — inconsistent enforcement across 22 API operations
**proof method:** same endpoint, token, and permissions; header form -> 400, body form -> 200 listing 27 private entries (names, identifiers, sizes, hashes). Escalated to read/modify plus public sharing links (byte-identical, verified via matching SHA-256, accessible unauthenticated) and temp upload URLs affecting files outside the sandbox.
**fp trap:** report closed as duplicate — another researcher reported the same vulnerability first, which confirms the vulnerability is real. Cross-account access was not demonstrated; impact limited to the account that authorized the app.
**chain opportunity:** representation-dependent authorization (header vs body vs query vs path) — test every parameter location for the same check; sandbox escapes via inconsistent enforcement
**tags:** authz-bypass, broken-access-control, medium

---
