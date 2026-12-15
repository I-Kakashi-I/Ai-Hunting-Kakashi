# HTTP/1.1 Must Die: The Desync Endgame

- source: `portswigger`
- date: 2025-08-06

**source:** portswigger
**date:** 2025-08-06
**entry point:** HTTP/1.1 request parsing discrepancies between front-end proxies and back-end servers
**precondition:** Target uses HTTP/1.1 upstream connection between front-end and back-end
**trust boundary:** Front-end proxy to back-end server connection (shared TCP/TLS socket)
**bypass:** Content-Length, Transfer-Encoding, Expect header, HTTP/1.0 downgrade, bare LF headers
**proof method:** Cross-request contamination via desync — victim receives attacker-controlled response
**fp trap:** 504 timeout responses during 0.CL probing are expected (not a sign of failure); look for early-response gadgets
**chain opportunity:** Desync → cache poisoning (CDN-wide), Desync → response queue poisoning, Desync → ATO via stolen responses
**tags:** http-smuggling, desync, 0.CL, CL.0, request-smuggling, cache-poisoning, expect-header, response-queue-poisoning

---
