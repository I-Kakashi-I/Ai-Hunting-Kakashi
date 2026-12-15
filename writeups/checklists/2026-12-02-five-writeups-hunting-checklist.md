# Hunting checklist — 2026-12-02 five writeups

Derived from the 2026-12-02 daily update (index 849). Checklist only — not a writeup, so the index stays 849.
Rules as always: in-scope targets only, safe proof only, skill gate before any test.

## 1. DNS rebinding → browser control of local DB tools (IBM i MCP — Critical)
Source: https://hackerone.com/reports/3883762
Technique: The IBM i MCP server exposes Streamable HTTP at `/mcp` with no effective Host/Origin validation and `MCP_AUTH_MODE=none` (no caller authentication). A malicious page uses DNS rebinding — its hostname keeps the attacker origin while resolving to `127.0.0.1` — then initialises a local MCP session, enumerates tools, and invokes IBM i SQL tools through the server-held `DB2i_HOST` / `DB2i_USER` / `DB2i_PASS` credential path. Demo reached `list_schemas` and the Mapepire backend init path (canary backend value, not a real IBM i account).
- [ ] Find localhost-bound services / MCP endpoints (`/mcp`, admin panels, DB tools) that a browser page could reach — check Host and Origin validation, and whether auth is actually enforced or set to none.
- [ ] Test DNS rebinding: a hostname you control that first resolves publicly, then to 127.0.0.1 — does the local service accept the request and keep the attacker origin?
- [ ] Enumerate tools/endpoints once a session initialises — proof = a tool call that reaches a backend (e.g. `list_schemas`), not just a 200 on the endpoint.
- [ ] FP check: a local service that validates Host/Origin or requires auth is not this bug. Only unauthenticated, browser-reachable control of a privileged backend counts.
- [ ] Rubrik angle: look for any localhost / MCP / agent endpoint in scope (console helpers, local dev tools, DB management) with the same missing Host/Origin + auth-none pattern.

## 2. SSRF bypass via IPv4-compatible IPv6 (::A.B.C.D) (HackerOne private_address_check — Low, $200, CVE-2026-72916)
Source: https://hackerone.com/reports/4133874
Technique: The `private_address_check` Ruby gem (HackerOne's fork, used as defence-in-depth against SSRF) did not account for IPv4-compatible IPv6 notation `::A.B.C.D`, so those addresses were not matched by its CIDR validation. Note the caveat in the report itself: no directly exploitable impact on HackerOne assets was demonstrated — this was a discretionary award for a library-layer gap.
- [ ] On any URL-fetch / webhook / SSRF-filtered endpoint, try private targets in IPv4-compatible IPv6 form: `::127.0.0.1`, `::10.0.0.1`, `::169.254.169.254` (and the same host in other encodings: decimal, octal, hex, 0x, trailing-dot).
- [ ] Proof = the server actually fetches / connects to the private target (response, timing, or Collaborator/DNS interaction), not just that the validator lets the string through.
- [ ] Compare the validator's view vs the fetcher's view — the gap lives where one parses the address differently from the other.
- [ ] FP check: validator bypass alone, with no private fetch, is a hardening note, not an SSRF — same bar the report itself sets.
- [ ] Maverics angle: any deployment/config field that fetches a URL (webhooks, callbacks, logo/icon URL, SSO metadata URL) is the place to try this family.

## 3. Blind XXE + SSRF → LFI, /etc/hosts exfiltrated (Mado)
Source: https://infosecwriteups.com/how-i-chained-xxe-and-ssrf-to-lfi-775202247dcb
Technique: Target accepts user-submitted XML. The request carried a DTD call to an external URL; switching Content-Type from `application/xml` to `application/json` changed the response from 500 to 400, and a Burp Collaborator URL finally got an interaction. An external `exploit.dtd` used `php://filter/convert.base64-encode/resource=/etc/hosts` to base64-encode the file and send it out-of-band to Collaborator — blind XXE confirmed by the file contents arriving, not by an error.
- [ ] Find any XML import/upload/parse endpoint (file upload, API body, config import) and test external DTD / external entities with a Collaborator URL first.
- [ ] If no interaction, vary the method (GET→POST) and Content-Type (`application/xml` vs `application/json`) — the parser path can change with either.
- [ ] Once OOB interaction lands, host an external DTD that reads a local file via `php://filter/convert.base64-encode/resource=/etc/hosts` and exfiltrates it to Collaborator.
- [ ] Proof = file contents returned out-of-band. A Collaborator ping alone proves SSRF/DTD fetch; the LFI needs the actual file data.
- [ ] Maverics angle: try XML-bearing endpoints in the console / import paths the same way — DTD fetch first, file read second.

## 4. Path traversal in Express.js via /static;/..%2f — $2,500
Source: https://medium.com/@cha0by3/comment-un-path-traversal-ma-permis-de-remporter-2-500-en-bug-bounty-9ecf18e4ab68
Technique: App mounts `express.static` (via `send`) at `/static`. Requesting `/static/` alone leaked the absolute path in an error. The bypass `/static;/..%2fpackage.json` works because Express strips the `/static` mount prefix, `send` URL-decodes `%2f`, and path normalisation treats `;` as a valid segment resolving `..` against the static root — while the `path.startsWith(root)` check still passes. It only goes back one level, but that was enough: `package.json` (internal Consul IP + employee name), `README.md` (internal CI/CD URLs), `idl/main.thrift` (internal Thrift RPC schema), npm package source (HeadlessX CMS API URL), and app source.
- [ ] On any `/static/` (or other static mount), first request the bare mount — an error leaking the absolute path tells you the root to escape from.
- [ ] Try the `;` bypass: `/static;/..%2fpackage.json`, plus variants (`..%2f`, `..;/`, `%2e%2e%2f`, `....//`) — one level back may be all you get, so pick files that live one level up.
- [ ] Target high-value files first: `package.json`, `README.md`, config / `.env`-adjacent files, internal API schema files — read what they actually contain, don't stop at a 200.
- [ ] Proof = real file contents (internal IPs/URLs/schema), not a 200 on an empty or public file.
- [ ] Maverics angle: probe the console's static asset mounts the same way, especially forgotten subdomains (the researcher found this on a subdomain others had skipped).

## 5. Android confused deputy: Reddit ShareActivity → private cache DB (vavkamil — $0, duplicate/informative)
Source: http://vavkamil.cz/blog/2026-12-01-android-reddit-cache/
Technique: Reddit's exported `ShareActivity` (ACTION_SEND) has a "Copy image" branch that copies the incoming intent's `ClipData` to the clipboard without validating it or the caller. Reddit's non-exported FileProvider maps `downloads` to the cache root (`<cache-path name="downloads" path="/" />`), so `content://com.reddit.frontpage.mx-sdk.fileprovider/downloads/<relative-path>` names any cache file. A zero-permission app sends that URI to ShareActivity, Reddit republishes it on the clipboard with a temporary read grant, and the app reads it. Apollo lock files (`apollo_cache_<username>.lck`, in a predictable nested cache dir) reveal account names, then `apollo_cache_<username>` SQLite DBs are fetched the same way — 851 cached GraphQL records with username, private email, city/country, communities. No tokens in the copy; stale DBs survive account deletion. Closed as duplicate/informative, $0.
- [ ] Mobile only — skip unless a mobile app is in scope. Decompile (apktool/JADX) and list exported activities + FileProviders and their `<paths>` mappings.
- [ ] Look for the pattern, not the app: an exported activity that republishes caller-supplied URIs/ClipData (share, copy, open) + a FileProvider whose path mapping reaches a cache/DB dir.
- [ ] Predictable filenames are the key — lock files, cache DBs, or other files whose names you can guess or enumerate from a listable dir.
- [ ] Proof = reading another app's private file you had no permission for (contents, not just a URI). A grant for a file you could already read proves nothing.
- [ ] Note: this one paid $0 and was a duplicate — check for prior reports on the same exported component before spending time, and treat it as a pattern to reuse on other apps, not a Reddit re-test.
