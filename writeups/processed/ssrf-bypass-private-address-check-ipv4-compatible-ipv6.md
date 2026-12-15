# SSRF Protection Bypass via IPv4-Compatible IPv6 Addresses in private_address_check

- source: `hackerone`
- date: 2026-12-01

**source:** hackerone
**date:** 2026-12-01
**url:** https://hackerone.com/reports/4133874
**entry point:** any outbound-request path gated by the private_address_check Ruby gem
**precondition:** application validates a user-supplied URL with private_address_check before fetching
**trust boundary:** SSRF deny-list/CIDR validation vs the HTTP client's address resolution
**bypass:** supply the target as an IPv4-compatible IPv6 address (::A.B.C.D, e.g. ::127.0.0.1); the gem's deny-list did not cover that notation, so the CIDR check passed and the client connected to the private/loopback address
**proof method:** disclosed HackerOne report by aidenh1, severity Low, $200 bounty, CVE-2026-72916; resolved; the report did not demonstrate exploitable impact on HackerOne assets, but the bypass was confirmed and prompted defense-in-depth fixes
**fp trap:** a bypass of the filter alone is not impact — it only matters where the fetched response or a reachable internal service turns it into data access; test the full chain, not just the validation miss
**chain opportunity:** IPv4-compatible IPv6 notation -> SSRF filter bypass -> requests to loopback/cloud-metadata/internal services; audit every SSRF guard for alternate IP notations (::ffff:a.b.c.d, octal/hex, 0x7f.0.0.1, decimal) the same way
**tags:** ssrf, ssrf-bypass, hackerone-hacktivity
