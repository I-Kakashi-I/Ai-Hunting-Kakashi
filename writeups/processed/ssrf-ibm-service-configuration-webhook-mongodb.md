# SSRF via Service Configuration

- source: `hackerone`
- date: 2026-12-01

**source:** hackerone
**date:** 2026-12-01
**url:** https://hackerone.com/reports/3943272
**entry point:** webhook-like service configuration feature on an IBM.com hosted application
**precondition:** attacker can supply a service/webhook URL to the configuration feature
**trust boundary:** an internet caller vs the internal network (internal ports, internal MongoDB)
**bypass:** the webhook-like feature did not properly validate the URL input, so the server acted as a proxy for attacker-chosen requests to internal or external endpoints; the researcher demonstrated internal port scanning and access to an internal MongoDB service
**proof method:** disclosed HackerOne report to IBM, reporter 570rm_, resolved; no severity rating assigned, no CVE ID
**fp trap:** webhook/callback URL fields often look SSRF-able but only return status codes — here internal port scanning and actual MongoDB access were demonstrated, which is what makes it confirmed; test with a collaborator URL plus internal targets and compare responses before calling it SSRF
**chain opportunity:** SSRF -> internal port scan -> MongoDB access -> pivot to internal services; webhook/service-configuration URL fields are a high-yield SSRF surface — test every URL-accepting config field (webhooks, avatars, link previews, import-from-URL) for internal reachability
**tags:** ssrf, ibm, webhook, hackerone-hacktivity
