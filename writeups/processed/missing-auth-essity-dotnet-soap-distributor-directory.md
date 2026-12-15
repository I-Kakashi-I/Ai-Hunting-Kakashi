# Unauthenticated .NET SOAP services on www.[redacted] expose a hidden B2B distributor directory and global download analytics

- source: `hackerone`
- date: 2026-12-03

**source:** hackerone
**date:** 2026-12-03
**url:** https://hackerone.com/reports/3794259
**entry point:** unauthenticated .NET SOAP (ASMX) services on an Essity production website
**precondition:** none — no account, no session, feature disabled in the UI but endpoints still live
**trust boundary:** a distributor directory and download analytics meant to be hidden / internal vs an anonymous internet caller
**bypass:** the ASMX endpoints were reachable without any authentication and returned the full B2B distributor directory (business contact details), global download analytics across multiple markets, and internal infrastructure details
**proof method:** disclosed HackerOne report to Essity, severity High (7-8.9), reporter deivizzzz, resolved; Essity removed the endpoints and the origin configuration and the reporter verified the fixes
**fp trap:** a disabled UI feature is not the same as a disabled endpoint — always probe the underlying service (ASMX/WSDL, API routes) directly even when the button is gone; also note the leak was business data, not just a version string, which is what makes it reportable
**chain opportunity:** unauthenticated service endpoint -> hidden business directory + analytics + infra details -> target list for phishing/social engineering and recon for deeper attacks on the same origin; test every legacy SOAP/ASMX/WCF surface the same way, especially ones the UI no longer links to
**tags:** missing-authentication, soap, info-disclosure, hackerone-hacktivity
