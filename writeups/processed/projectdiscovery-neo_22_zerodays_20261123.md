# Beyond the Model: Neo Hunts, Exploits, and Proves 22 Zero-Days

- source: `projectdiscovery`
- date: 2026-03-20

**source:** projectdiscovery
**date:** 2026-03-20
**entry point:** AI-driven code review and runtime exploitation of open-source applications
**precondition:** Target is a deployable open-source application
**trust boundary:** Application authentication and authorization boundaries
**bypass:** Regex bypass via query string (Budibase), exec() sandbox escape (Crawl4AI), hardcoded JWT secret (ClaudecodeUI), zipfile path traversal (changedetection.io)
**proof method:** Working PoCs with OAST callbacks, file reads, privilege escalation, RCE confirmation
**fp trap:** AI false positive rate ~10-20% (vendor-reported); code that "looks right" but has logic flaws
**chain opportunity:** Auth bypass → admin escalation → SSRF → internal network mapping (Budibase chain)
**tags:** ai-security, zero-day, auth-bypass, rce, ssrf, xss, sqli, lfi, zip-slip, mass-assignment, idor, xpath-injection

---
