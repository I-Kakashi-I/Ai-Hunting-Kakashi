# lfi


## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Create memory/targets/lfi.md with: (A) Probe ladder for absolute-path sinks (no traversal): /proc/self/environ -> /proc/self/cmdline -> /proc/version -> /proc/self/maps -> /etc/passwd -> /etc/shadow (if compiler-based). (B) Sink inventory: ?file=, ?page=, ?template=, ?download=, ?path=, ?lang=, ?img=, ?include=; PLUS server-side SCSS/Sass compilers (Drupal 7 Apigee portals confirmed), PLUS URL-handler path endpoints (/services/<url>) accepting file://. (C) False-positive note: a path echoed in an error without content is NOT LFI — only confirm when file contents or decoded base64 appears. (D) Chain patterns observed in writeups: auth-bypass -> admin dashboard -> ?file= sink (Google); SCSS @import -> /etc/shadow (Apigee, root-UID compiler); file:// in URL-handler path (Nokia). (E) Multi-replica tell: hostname rotation in /proc reads -> prefer secret harvesting over log poisoning. (F) Hardened-sandbox tell: /proc readable but /proc/*/fd, ssh, logs blocked -> no RCE via log poisoning, mine env vars instead. (G) FP-guard: compile-error output that reveals the filename but NOT the body -> LEAD, not CONFIRMED.

## Checklist additions from writeups corpus -- 2026-11-05

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Create memory/targets/lfi.md with: (A) Probe ladder for absolute-path sinks (no traversal): /proc/self/environ -> /proc/self/cmdline -> /proc/version -> /proc/self/maps -> /etc/passwd -> /etc/shadow (if compiler-based). (B) Sink inventory: ?file=, ?page=, ?template=, ?download=, ?path=, ?lang=, ?img=, ?include=; PLUS server-side SCSS/Sass compilers (Drupal 7 Apigee portals confirmed), PLUS URL-handler path endpoints (/services/<url>) accepting file://. (C) False-positive note: a path echoed in an error without content is NOT LFI — only confirm when file contents or decoded base64 appears. (D) Chain patterns observed in writeups: auth-bypass -> admin dashboard -> ?file= sink (Google); SCSS @import -> /etc/shadow (Apigee, root-UID compiler); file:// in URL-handler path (Nokia). (E) Multi-replica tell: hostname rotation in /proc reads -> prefer secret harvesting over log poisoning. (F) Hardened-sandbox tell: /proc readable but /proc/*/fd, ssh, logs blocked -> no RCE via log poisoning, mine env vars instead. (G) FP-guard: compile-error output that reveals the filename but NOT the body -> LEAD, not CONFIRMED.

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Source: `skills2/hunt-lfi/SKILL.md` (24 disclosed reports) + writeups/index.md grep (local-file-inclusion-lfi-* corpus).

### Crown-jewel technique: PHP filter-chain → RCE (no upload, no writable file)
The modern flagship LFI escalation (Synacktiv, 2022): if you have ANY `php://`-capable read primitive (`include`/`require`/`file_get_contents` on the param), chained `iconv` charset conversions inside `php://filter` can forge an arbitrary `<?php ... ?>` payload in-memory — `include()` then runs it. **No upload endpoint, no log access, no writable path required.** Generate with the public `php_filter_chain_generator` tool (`git clone https://github.com/synacktiv/php_filter_chain_generator`), feed it the desired PHP, drop the resulting long `php://filter/convert.iconv...` string into the sink. Payloads run 10-50KB — move to a POST body if the param is length-capped. This works even when log poisoning fails (unreadable logs, `open_basedir` set) — **try this before concluding a php:// read primitive is "just" an info leak.**
Always base64-encode PHP source reads (`php://filter/convert.base64-encode/resource=index.php`) — raw `<?php ?>` content gets parsed/swallowed and you see nothing.

### Bypass ladder additions (traversal filters)
`....//` (re-forms `../` after a single-pass `../` strip) · `..%2f` (single encode) · `..%252f` (double encode, when the server decodes twice) · `%c0%ae%c0%ae%2f` (overlong UTF-8, legacy servers only) · null byte `%00` (PHP < 5.3.4 only) · `?`/`#` truncation when a fixed extension (`.php`) is appended server-side · Windows: `..\..\..\windows\win.ini`, `..%5c..%5c`.

### Named CVEs worth fingerprinting for directly
- **CVE-2021-41773 / CVE-2021-42013** — Apache 2.4.49/2.4.50 path-normalization traversal. `curl --path-as-is "http://target/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd"` (the `--path-as-is` flag is required; curl normalizes `%2e` by default). If the alias has `Options +ExecCGI` (e.g. `/cgi-bin/`), the same primitive upgrades straight to RCE — always re-probe every alias once one shows traversal, the max across aliases is the real severity, not the average.
- **CVE-2024-4577** — PHP-CGI argument injection on Windows (Best-Fit encoding), common on XAMPP-style stacks.

### Archive/image sinks that aren't `?file=` at all
- **Zip Slip / tar-symlink escape**: a server that untars/unzips a user-supplied archive and follows `../../` entry names or embedded symlinks reads/writes outside the extraction dir. Confirm with a unique canary written outside the upload dir.
- **ImageMagick MSL/MVG coder read-sink**: `label:@/etc/passwd` as the filename/label, or an MSL payload `<image xlink:href="msl:/etc/passwd">` — reads local files via image-conversion features with no `?file=` param at all (ImageTragick CVE-2016-3714 family). Pairs with file-upload.md.

### Real-impact anchor cases (from writeups/index.md, local-file-inclusion-lfi-* slugs — cite exact slug when writing a report)
- `local-file-inclusion-lfi-lfi-in-apigee-portals` — SCSS `@import` chain → `/etc/shadow` on a root-UID compiler.
- `local-file-inclusion-lfi-lfi-in-nokia-maps` — `file://` accepted directly in a URL-handler path param (not a traditional `?file=` sink).
- `local-file-inclusion-lfi-lfi-to-rce-on-deutche-telekom-bugbounty`, `local-file-inclusion-lfi-from-lfi-to-rce-via-php-sessions`, `local-file-inclusion-lfi-bugbounty-journey-from-lfi-to-rce` — three independent LFI→RCE escalation writeups; cross-check technique (session poisoning vs. filter-chain vs. log poisoning) before reusing the chain blindly.
- `local-file-inclusion-lfi-chain-the-bugs-to-pwn-an-organisation-lfi-unrestricted` — LFI chained with an unrestricted file-upload bug for full RCE; always check whether an LFI target ALSO has a nearby upload sink.

## Checklist additions distilled from writeups corpus -- 2026-11-05 -- devanshbatham-awesome-bugbounty-writeups

> Distilled from writeups corpus -- 2026-11-05 (source: devanshbatham-awesome-bugbounty-writeups)

Create memory/targets/lfi.md with: (A) Probe ladder for absolute-path sinks (no traversal): /proc/self/environ -> /proc/self/cmdline -> /proc/version -> /proc/self/maps -> /etc/passwd -> /etc/shadow (if compiler-based). (B) Sink inventory: ?file=, ?page=, ?template=, ?download=, ?path=, ?lang=, ?img=, ?include=; PLUS server-side SCSS/Sass compilers (Drupal 7 Apigee portals confirmed), PLUS URL-handler path endpoints (/services/<url>) accepting file://. (C) False-positive note: a path echoed in an error without content is NOT LFI — only confirm when file contents or decoded base64 appears. (D) Chain patterns observed in writeups: auth-bypass -> admin dashboard -> ?file= sink (Google); SCSS @import -> /etc/shadow (Apigee, root-UID compiler); file:// in URL-handler path (Nokia). (E) Multi-replica tell: hostname rotation in /proc reads -> prefer secret harvesting over log poisoning. (F) Hardened-sandbox tell: /proc readable but /proc/*/fd, ssh, logs blocked -> no RCE via log poisoning, mine env vars instead. (G) FP-guard: compile-error output that reveals the filename but NOT the body -> LEAD, not CONFIRMED.
