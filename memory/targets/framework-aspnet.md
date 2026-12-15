# ASP.NET (Webforms / WCF / SharePoint-adjacent) — tech-stack vuln knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

> Note: if the app shows **XSS protection explicitly enabled** as an ASP.NET banner/feature
> and no other weaknesses are obvious, deprioritize XSS testing and focus effort elsewhere
> first (ViewState, WCF, Telerik, debug endpoints below) — the request validator makes naive
> reflected XSS unusually hard to land on this stack, so time is better spent on the stack's
> actual headline bug class: deserialization.

## Fingerprinting

**Response headers:**
```
X-AspNet-Version: 4.0.30319          (classic .NET Framework — disclosure on its own)
X-Powered-By: ASP.NET
X-AspNetMvc-Version: 5.2
Server: Microsoft-IIS/10.0
Set-Cookie: ASP.NET_SessionId=...
Set-Cookie: .ASPXAUTH=...            (Forms auth cookie)
```
**Body signals:**
```
<input type="hidden" name="__VIEWSTATE" ...>
<input type="hidden" name="__VIEWSTATEENCRYPTED" value="" />   <- EMPTY = signed-only, not encrypted (exploitable if key leaks)
<input type="hidden" name="__EVENTVALIDATION" ...>
<input type="hidden" name="__REQUESTDIGEST" value="0x...,...">  <- SharePoint CSRF token; if anon-issued, pivot to SharePoint-specific knowledge
```
`__VIEWSTATE` in the body = classic Webforms (NOT MVC/Razor Pages/Blazor — those don't use ViewState).

**Crown jewel targets:** SharePoint farms (any version) with sign-only ViewState + permissive `ToolPane.aspx`; Telerik UI for ASP.NET AJAX (`Telerik.Web.UI.WebResource.axd`); classic Webforms enterprise portals (banking/dealer/HR); forgotten WCF admin services (`*.svc`); Sitecore/DotNetNuke/Umbraco (ViewState + CMS-specific deserialization sinks).

## Testing Checklist

1. Trigger a stale-ViewState 500 to get the `Version Information: Microsoft .NET Framework Version:X.X.XXXXX; ASP.NET Version:X.X.XXXX.X` banner.
2. Spider for every form containing `__VIEWSTATE`; check `__VIEWSTATEENCRYPTED` — empty means signed-only (needs only the validation key to forge).
3. Run the 7-shape ViewState parser-error differential (below) — proves whether two distinct deserialization entry points exist, one dispatching before MAC validation.
4. Probe `trace.axd` and `elmah.axd` anonymously — 200 on either is Critical by itself (full request dumps / stack traces with credentials).
5. Enumerate every `.svc` file; fetch `?wsdl` and `?mex` — metadata is often anonymously enumerable even when the service itself requires auth.
6. Test request-validator bypass categories (cookie/Referer/JSON body/path-segment — the default validator only covers URL-encoded query/body).
7. Check `customErrors` mode via a forced 500 — stack traces + file paths + connection strings = finding.
8. If Telerik is fingerprinted, check version against CVE-2017-11317 / CVE-2017-11357 / CVE-2019-18935.
9. If SharePoint markers appear, pivot — see `enriched-security-skills`/SharePoint-specific knowledge (own memory file: consider adding `sharepoint.md` if not already present).

## Technique / Payload Library

**Stack-trace fingerprint:**
```bash
curl -sk -X POST "https://target.example/page.aspx" --data "__VIEWSTATE=AAAA&__VIEWSTATEGENERATOR=AAAA"
# Look for: "Validation of viewstate MAC failed" (signed ViewState) vs
#           "The state information is invalid for this page" (ALTERNATE parser path) vs
#           "Version Information: Microsoft .NET Framework Version:X.X.XXXXX" (exact patch level)
```

**ViewState parser-error differential (7 shapes — Python):**
```python
import requests, re
S = requests.Session(); S.verify = False
r = S.get("https://target.example/path/page.aspx")
real_vs = re.search(r'__VIEWSTATE" id="__VIEWSTATE" value="([^"]+)', r.text).group(1)
real_vsg = re.search(r'__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="([^"]+)', r.text).group(1)
for label, vs in [("trivial","AAAA"),("real",real_vs),("flipped-bit",real_vs[:50]+"X"+real_vs[51:]),
                  ("oversize","A"*100000),("base64","VGVzdE1hcmtlcjY3OFhZWg=="),("xml-shaped","<xss/>"),
                  ("losformatter","/wEPDwUKMTcxNzgyOTQwMmRkkz9p4lzA"+"A"*50)]:
    r = S.post("https://target.example/path/page.aspx", data={"__VIEWSTATE": vs, "__VIEWSTATEGENERATOR": real_vsg})
    print(label, r.status_code)
```
The differential between `xml-shaped`/`losformatter` and the rest proves two distinct deserialization entry points — one hitting a legacy parser BEFORE MAC validation on certain payload shapes.

**Disclosure checks:**
```bash
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.example/trace.axd"     # 200 = full dump, Critical
curl -sk -o /dev/null -w "%{http_code}\n" "https://target.example/elmah.axd"     # 200 = error log, High
# trace.axd localhost-only bypass attempt (if the mode trusts X-Forwarded-For):
curl -sk "https://target.example/trace.axd" -H "X-Forwarded-For: 127.0.0.1"
```

**WCF service enumeration:**
```bash
grep -oE '/[a-zA-Z0-9/_-]+\.svc' body.html | sort -u
curl -sk "https://target.example/Service.svc?wsdl" | xmllint --format - | head -60
```

**Request-validator bypass categories:**
```
?q=%3cscript%3e                      (URL-encoded, version-dependent)
?q=<svg/onload=alert(1)>             (depends on validator version)
?q=javascript:alert(1)               (no < at all -- passes validator)
Cookie: foo=<script>                 (cookie body not validated by default)
Referer: http://x.com/<script>       (referer not validated in classic ASP.NET)
```

**Telerik RCE gate (requires leaked machineKey + telerikEncryptionKey for CVE-2019-18935):**
```bash
curl -sk "https://target.example/Telerik.Web.UI.WebResource.axd?type=rau" -X POST
```

## Known CVEs (high-signal sample)

- **CVE-2017-11317 / CVE-2017-11357** — Telerik UI RadAsyncUpload RCE (keys baked into public DLLs of affected versions, pre-2017Q1 builds especially).
- **CVE-2019-18935** — Telerik UI deserialization RCE via `dialogParametersHolder`, requires encryption keys.
- **CVE-2021-42237** — Sitecore CMS ViewState + Sitecore-specific deserialization chain.
- **CVE-2019-0604** family — SharePoint SafeControl/Picker.aspx deserialization bypass (inheritance-gate only).
- **CVE-2025-53770** ("ToolShell") — SharePoint ToolPane.aspx + anonymous FormDigest + unencrypted ViewState precondition chain (relevant on any permanently-unpatched SP farm, e.g. EoL SP2013).

## Known False-Positive Patterns

- `__VIEWSTATEENCRYPTED` empty is a PRIMITIVE, not a finding on its own — it is Low-Medium until the validation key is actually recovered and a forged payload is demonstrated.
- Stack traces from forced 500s are Low severity unless they contain live credentials/connection strings — "verbose error" vs "live bearer token in error log" is the triage line (see `triage-validation`).
- `trace.axd` 403 may mean localhost-only mode reading `Request.UserHostAddress` — worth one `X-Forwarded-For: 127.0.0.1` retry, but a continued 403 after that is a real control, not a bypassable one.
- Cross-node ViewState MAC failures (farm topology leak via error message) are informational/Low, not independently reportable as RCE.

## Evidence Requirements

- Full chain to actual impact: reproduced RCE (command execution or OOB callback) or confirmed live-credential disclosure — a "primitive confirmed" (signed-only ViewState alone, parser differential alone) is NOT Critical/High without the chain completed.
- Each reproduction step must be copy-pasteable (curl/Python) so a triager can reproduce in under 10 minutes.
- For RCE chains, cite the exact public exploit tool and gadget chain used (ysoserial.net, viewgen, telerik-revda).

## Related Writeups

- No dedicated ASP.NET writeup found in `writeups/processed/` as of 2026-11-09.

## Sources

- skills2: `hunt-aspnet/SKILL.md`

Cross-refs: `memory/targets/deserialization.md`, `memory/targets/rce.md`, `memory/targets/sharepoint.md` (if present), `memory/targets/ntlm-info-disclosure.md`, `memory/targets/file-upload.md` (Telerik/CMS upload-handler RCE), `memory/triage-lessons.md`.
