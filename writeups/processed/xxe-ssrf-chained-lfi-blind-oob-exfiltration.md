# How I Chained XXE and SSRF To LFI

- source: `infosecwriteups`
- date: 2026-12-01

**source:** infosecwriteups
**date:** 2026-12-01
**url:** https://infosecwriteups.com/how-i-chained-xxe-and-ssrf-to-lfi-775202247dcb
**entry point:** XML submission/processing endpoint accepting a DTD reference to an external URL
**precondition:** server-side XML parser resolves external DTDs; attacker controls an ngrok host and a Burp Collaborator
**trust boundary:** server-side XML parser vs attacker-controlled external resources
**bypass:** send an external DTD reference; initial probes got no callback until the Content-Type was switched from application/xml to application/json (500 -> 400), then a Burp Collaborator URL confirmed out-of-band interaction; host exploit.dtd on ngrok using php://filter/convert.base64-encode/resource=/etc/host so the server reads /etc/hosts, base64-encodes it, and posts it to the collaborator
**proof method:** confirmed blind XXE via OOB interaction; retrieved /etc/hosts contents and exfiltrated them base64-encoded to Burp Collaborator
**fp trap:** a DTD fetch that only hits your server proves the parser resolves externals, not file access — the file read + exfiltration to the collaborator is the proof; also verify the parser behavior per Content-Type, since the same endpoint behaved differently
**chain opportunity:** blind XXE -> SSRF to attacker DTD -> LFI/file read via php://filter -> OOB exfiltration; same chain anywhere an XML parser accepts external DTDs, and the Content-Type switch is a useful variant when the first probe is silent
**tags:** xxe, ssrf, lfi, medium
