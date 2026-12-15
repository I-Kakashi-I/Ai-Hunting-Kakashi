# XXE — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-xxe.md for the full playbook.

## Entry points to check
- [ ] Any endpoint accepting raw XML (`Content-Type: application/xml` or `text/xml`)
- [ ] SOAP endpoints and SAML `AssertionConsumerService` (XML inside a POST body)
- [ ] File uploads that are XML internally: DOCX, XLSX, PPTX, SVG, ODF
- [ ] RSS/Atom feed import or "import from URL" features that parse XML
- [ ] Any API that accepts both JSON and XML on the same endpoint (Content-Type switch often
      routes to a different, less-hardened parser)

## Quick tests
- [ ] Classic external entity + `SYSTEM "file:///etc/passwd"` to confirm local file read
- [ ] Blind/OOB variant via parameter entity + external DTD hosted on your own server, with a
      Collaborator-style callback to confirm the parser fetched it
- [ ] Billion-laugh / entity-expansion payload ONLY if explicitly authorized (DoS risk — check
      scope rules first, this is destructive testing)
- [ ] SSRF-via-XXE: `SYSTEM "http://internal-host/"` to pivot into internal network reachability

## Red flags that mean "stop and go deep"
- [ ] Response reflects file contents or an error message containing file-read artifacts
- [ ] OOB callback received from a DTD/entity fetch, even with no direct data reflected (blind XXE)
- [ ] Any XML parser error message that names the underlying library (libxml2, Xerces, etc.) —
      check that library's default external-entity-handling behavior

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Parser rejects DOCTYPE declarations outright (hard error) before ever reaching entity resolution
  — confirm the rejection happens pre-parse, not just that your specific payload syntax was wrong
- XML accepted but parsed with a hardened library default (e.g. `defusedxml`) that disables
  external entities by default — test with a DIFFERENT payload shape before ruling out entirely

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: `skills2/hunt-xxe/SKILL.md` (10 disclosed reports) + `skills2/File Upload/File Upload.md` + writeups/index.md grep.

### Pre-severity triage probe (do this BEFORE investing in payloads)
Inline entity probe first: `<!DOCTYPE foo [<!ENTITY hello "world!">]><root>&hello;</root>`. If `world!` does NOT echo back, entity expansion is disabled at the parser level and `SYSTEM file://` will not work either — stop and pivot, don't burn cycles on a hardened parser. 2026 reality check: most mainstream ecosystems have hardened defaults since 2018-2024 (Python `xml.etree.ElementTree` ≥3.7.1, `lxml` ≥5.x/6.x, Ruby Nokogiri default, .NET `XmlReader` default since 4.5.2) — fingerprint the stack (`Server:`/`X-Powered-By` headers) before assuming XXE applies. Java (SAX/DOM/JAXB without explicit hardening), PHP `DOMDocument`/`simplexml_load_*` with `LIBXML_NOENT`, older Struts, and legacy/firmware XML processors remain vulnerable by default.

### Technique additions
- **Entry points often missed**: `/api/v*/xml`, SOAP `/service.asmx`, `/xmlrpc`, WebDAV, GraphQL multipart with an XML part, and any JSON endpoint where swapping `Content-Type: application/json` → `application/xml` with an equivalent XML body is silently accepted by a secondary/legacy parser.
- **Local-DTD repurposing for zero-egress exfil**: when both `file://` and external-DTD fetch are network-blocked, reference a DTD already on disk (`file:///usr/share/yelp/dtd/docbookx.dtd` is common) and redefine one of its internal entities to chain a local file read into the parse error — needs zero network egress at all (PortSwigger technique).
- **DOCX/XLSX/PPTX/SVG are XML under the hood** — inject the parameter-entity DTD into `[Content_Types].xml` or `word/document.xml` inside the Office ZIP. SVG upload XXE chains straight into SSRF (`<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">` inside an uploaded SVG thumbnailed server-side).
- **WAF/filter bypass ladder for XXE specifically**: case-variation (`<!DoCtYpE>`), full UTF-16 encoding of the payload, parameter entity instead of general entity, numeric-character-reference encoding of the scheme (`&#x66;&#x69;&#x6c;&#x65;:///etc/passwd`), chunked transfer-encoding to defeat signature-based WAF inspection.
- **Error-based exfil when OOB egress is fully blocked** (DNS included): nest a nonexistent-file read so the parser's own error message leaks the real file's content — `<!ENTITY % file SYSTEM "file:///etc/passwd"><!ENTITY % eval "<!ENTITY % error SYSTEM 'file:///notexist/%file;'>">%eval;%error;`.
- **Alternative schemes when `file://` is blocklisted**: `php://filter/convert.base64-encode/resource=`, `jar:file:///etc/passwd!/` (Java), `netdoc:///etc/passwd` (Java), `gopher://internal-service:80/_GET%20/`.

### Real-impact anchor cases
- Twitter SMS/SXMP SOAP servlet XXE, H1 #248668 (2017), $10,080 — classic reference case for SOAP XXE confirmed via both callback and reflected file read.
- Zivver SVG profile-picture upload → SSRF, H1 #897244 (2020) — thumbnailer resolved external entities with no entity-resolver shutdown.
- Open-Xchange blind XXE via PPTX import, H1 #334488 (2018), $2,000 — modifying `ppt/slides/slide1.xml` inside the .pptx ZIP, OOB-required.
- Adobe Commerce/Magento "CosmicSting" CVE-2024-34102 — XXE-to-RCE via nested `simplexml_load_string()` deserialization reading `app/etc/env.php` admin crypt-key, then forging an admin token → full RCE. CVSS 9.8, exploited in the wild, 2024.
- A single vulnerable shared-backend XML-parsing microservice was reachable through 26+ public Uber subdomains — one XXE endpoint, dozens of in-scope domains compromised. Always test every subdomain sharing the same backend once one is confirmed vulnerable.

### False-positive / severity discipline
- A blind XXE that only fires an OOB DNS callback with **no data exfil** is Low/Medium ("this parser fetches entities"), not Critical. Critical requires proof of file read or internal HTTP reach — put the actual `/etc/passwd` content or IMDS JSON in the report, not just "callback received."
- SVG/DOCX upload "succeeding" with no server-side parsing/rendering step is not XXE — confirm the file is actually processed (thumbnail, preview, conversion) before claiming the class applies.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: momo1239.github.io "Discovering a Blind XXE in an ICS Web App" (clean fetch).

- **SSO/SAML endpoints are high-value XML-parsing surfaces by default.** Any endpoint
  that consumes `SAMLRequest`/`SAMLResponse` is parsing attacker-influenced XML
  server-side — treat it as an XXE candidate, not just an auth-bypass target.
- **Verbose errors are recon, not noise.** A 500 on an unrelated endpoint
  (`logout.aspx`) that leaked stack/platform details told the author the backend stack
  before they ever touched the SAML flow — don't skip reading full error bodies during
  basic fuzzing.
- **Two-stage confirmation beats inferring from an error message alone.** An error
  suggesting the parser tried to resolve an external entity is a lead; an actual inbound
  callback received on attacker-controlled infrastructure is proof. Always escalate from
  "looks like it resolved" to "I received the callback" before calling it confirmed.
- **A failed in-band file read is a pivot signal, not a dead end.** When direct
  reflection fails, that's "blind XXE" — switch to the external-DTD + parameter-entity
  chaining pattern (`%file; %eval; %exfil;`) to exfiltrate file contents via an
  attacker-controlled outbound request (query string on the attacker's own server,
  recovered from access logs) instead of concluding the class doesn't apply.
