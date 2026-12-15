# 31 Bite-Sized Tips, Techniques, and Bug Bounty Resources for 2026

- source: `intigriti`
- date: 2026-01-22

**source:** intigriti
**date:** 2026-01-22
**entry point:** Multiple attack surfaces across web applications
**precondition:** Varies by technique
**trust boundary:** Application input validation, authentication, authorization
**bypass:** WAF origin IP bypass, CSP via JSONP, magic bytes for file upload, JWT none/kid injection, UTF-7 XXE
**proof method:** Various per technique
**fp trap:** Redirecting subdomains may still have live paths; test cards require explicit permission
**chain opportunity:** Blind XSS in every request via proxy rule, SSRF port scan for escalation, Self-XSS + CSRF = Stored XSS
**tags:** methodology, recon, xss, ssrf, file-upload, xxe, nosql, csrf, graphql, cors, jwt, business-logic, cloud-storage, wordpress

---
