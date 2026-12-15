# How I Found a Critical Stored XSS on Royco, Proved On-Chain Fund Theft, and Got $0 After 4 Months

- source: `medium`
- date: 2026-11-30

**source:** medium
**date:** 2026-11-30
**url:** https://medium.com/@w0lf3ense/how-i-found-a-critical-stored-xss-on-royco-proved-on-chain-fund-theft-and-got-0-after-4-months-0369d03bdc64
**entry point:** `POST https://app.royco.org/api/v1/market/create` — market description field, rendered with `react-markdown` + `rehype-raw` and no sanitizer; CSP has no `script-src` directive
**precondition:** none — the endpoint is unauthenticated, performs no ownership check, and is first-writer-wins on the market ID (public `txHash` used as primary key)
**trust boundary:** unauthenticated caller vs stored content rendered in the `app.royco.org` origin for every visitor
**bypass:** no auth/ownership to bypass; an `<iframe srcdoc="<script>...">` in the description executes arbitrary JavaScript in the trusted origin
**proof method:** injected 3 test markets on Sepolia testnet via curl with a script payload; `HTTP 201 "Market created successfully"`; opening the market page fired `alert(document.domain)` with `document.domain === "app.royco.org"`
**fp trap:** Immunefi closed the report at $0 arguing "social engineering" (victim must visit a page and approve a MetaMask prompt). Author rebuts: every stored XSS needs a visit; MetaMask shows "Request from app.royco.org", a trusted origin; verified mainnet markets can be front-run the same way. The stored XSS itself is proven; only the fund-theft framing was contested.
**chain opportunity:** stored XSS in a trusted DeFi origin -> malicious transaction approval -> on-chain fund theft; same unauthenticated-write + unsanitized-render pattern in other dApp frontends
**tags:** stored-xss, medium

---
