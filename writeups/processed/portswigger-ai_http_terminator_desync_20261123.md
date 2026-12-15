# Can AI Do Novel Security Research? The HTTP Terminator

- source: `portswigger`
- date: 2026-08-05

**source:** portswigger
**date:** 2026-08-05
**entry point:** Automated AI-driven HTTP/1.1 desync trigger generation and exploitation
**precondition:** Target accessible over HTTP/1.1 with upstream connection reuse
**trust boundary:** Front-end proxy to back-end server
**bypass:** HTTP/1.0 + Transfer-Encoding:gzip, multipart/byteranges Content-Type, dangling-byte RQP, dual Content-Length
**proof method:** Response Queue Poisoning (victim response theft), OAST callbacks, memory leaks
**fp trap:** AI agents mistook HTTP pipelining for vulnerability; deterministic code gates blocked false fingerprints (zero FPs)
**chain opportunity:** Desync → RQP → stolen auth tokens/API keys, Desync → memory disclosure, Desync → cache poisoning
**tags:** http-smuggling, desync, ai-security-research, response-queue-poisoning, CL.0, memory-leak, f5-bigip, apache-traffic-server

---
