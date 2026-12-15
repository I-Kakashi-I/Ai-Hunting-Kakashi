# DNS rebinding vulnerability allows browser-based control of database management tools

- source: `hackerone`
- date: 2026-12-01

**source:** hackerone
**date:** 2026-12-01
**url:** https://hackerone.com/reports/3883762
**entry point:** locally-bound database-management / MCP HTTP endpoint, reached from the victim's browser
**precondition:** victim visits an attacker page; attacker controls a domain with a short DNS TTL
**trust boundary:** browser same-origin policy vs a service that trusts loopback binding as authentication
**bypass:** attacker domain first resolves to the attacker server, then rebinds to the victim's loopback/internal address; the service's Origin/Host hostname check passes because both headers derive from the attacker-controlled page URL, so the rebinding page is treated as same-origin and its requests dispatch MCP/database tool calls
**proof method:** disclosed HackerOne report to IBM, severity Critical, reporter avishaigonen; analyzed, remediated, resolved; related public instance of the same flaw class is DBHub (CVE-2026-61742), where the same Origin/Host check was bypassed the same way
**fp trap:** an Origin/Host equality check looks like a guard but proves nothing after a rebind — both headers are attacker-controlled strings; only binding the service to an authenticated channel or validating the resolved IP stops it
**chain opportunity:** DNS rebinding -> unauthenticated MCP/database tool calls from the victim's browser -> read/write database contents with the service's own credentials; same flaw anywhere a local HTTP service uses Origin/Host comparison as its only browser guard
**tags:** dns-rebinding, auth-bypass, hackerone-hacktivity
