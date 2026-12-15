# Unconventional Attack Vector Bank

> Non-OWASP and lateral attack vectors that exploit platform-specific behaviors,
> protocol quirks, and design patterns often missed by standard checklists.
> Each entry: vector, where it appears, proof concept, why scanners miss it.

## Protocol & Transport Layer

| Vector | Where | How | Scanner Miss |
|--------|-------|-----|--------------|
| **HTTP/2 Rapid Reset** | Any HTTP/2 endpoint | Send RST_STREAM on HEAD — DoS on origin | Scanners default to HTTP/1.1 |
| **HTTP/2 CONNECT method** | HTTP/2 proxies | CONNECT / — tunnel through proxy | Not in HTTP/1.1 tooling |
| **TRAILING_HEADERS h2 frame** | NGINX + HTTP/2 | Headers after body → request smuggling | Fixed-length HTTP/1.1 assumption |
| **HTTP/2 SETTINGS overlap** | NGINX 1.16-1.17 | Overlapping settings frame → header injection | Single-frame assumption |
| **TLS renegotiation attack** | SSL-enabled hosts | Unauthenticated renegotiation → inject headers | TLS assumed secure |
| **WebSocket downgrade** | WSS endpoints | Connect via ws:// behind HTTPS-only cookie | Cookie scope bypass |
| **gRPC-Web without auth** | Internal gRPC-Web | Proxy internal gRPC over HTTP | Internal-only assumption |
| **SSE (Server-Sent Events) injection** | /events, /stream endpoints | Inject HTML via SSE data stream → stored XSS | Not a traditional endpoint |

## Browser & Client-Side

| Vector | Where | How | Scanner Miss |
|--------|-------|-----|--------------|
| **PostMessage origin confusion** | SPA iframe communication | Send message from trusted origin to untrusted | No iframe context in scanners |
| **Service Worker takeover** | Apps with SW registration | Register SW from attacker subdomain → intercept requests | Requires SW scope match |
| **SharedWorker cross-tab hijack** | Multi-tab apps | Read/write SharedWorker storage from another tab | Single-tab assumption |
| **Web USB/Web Serial abuse** | Hardware-integrated apps | Enumerate device → send commands via JS | Requires hardware presence |
| **Web Bluetooth enumeration** | IoT-integrated apps | List nearby devices → exploit insecure pairing | BLE stack dependent |
| **Clipboard API write-on-read** | Mobile browsers | `document.execCommand('paste')` → steal password from clipboard | Client-side only |
| **Web Share API cross-origin** | Mobile SPAs | Share data to attacker app via deep link | Mobile-only |
| **Presentation API injection** | Corporate environments | `navigator.presentation.defaultSender` → hijack display | Requires external display |
| **WebRTC IP leak via STUN** | Video/audio apps | GetLocalCandidates → discover internal IP | Only fires on media endpoint |
| **Background sync persistence** | PWA apps | Offline action executes when back online → state change | Requires offline→online transition |

## Platform-Specific & Behavioral

| Vector | Where | How | Scanner Miss |
|--------|-------|-----|--------------|
| **URL hash routing SSRF** | Single-page apps | `http://host/api?url=http://internal#param` — hash not sent to server | Hash fragment dropped |
| **Fragment-based cache key** | CDN + SPA | Different hashes served same page → cache poisoning per fragment | Cache key ignores fragment |
| **Query string in body** | GraphQL/REST hybrid | POST body contains `?` in field value → interpreted as query | Content-type routing confusion |
| **Accept-Language header injection** | Multi-language apps | `Accept-Language: en, <script>` — reflected in error template | Rarely tested header |
| **X-Forwarded-Client-Cert** | Cloud load balancers | `X-Forwarded-Client-Cert=By=spn&Host=internal` — override client cert | LB-specific header |
| **Double-decoded JWT** | Multi-layer apps | Token signed once, decoded twice by different layers → alg confusion | Single decode assumed |
| **ZAP/Burp session collision** | Session-per-request | Same session token across requests treated as one user | State assumption |
| **JSON number precision** | Large integer fields | JavaScript `Number` vs integer — mass assignment with precision overflow | Type coercion ignored |
| **XML enum injection** | SOAP/XML APIs | Field accepts enum; send unexpected value → path traversal in switch | Schema-defined values only |
| **CSV injection (formula)** | Excel-export endpoints | `=cmd|'=/C calc!A0'` — command execution on open | Only visible in client |
| **URL authority smuggling** | Host header apps | `http://host@evil.com/path` — different parser interpretations | Authority normalization assumed |
| **Percent-encoded double path** | Path routers | `/api/%2fusers` → `/api/users` — bypass path restrictions | Single decode |
| **Backslash path traversal** | Windows apps | `/api/files\..\..\secret` — backslash as directory separator | Forward-slash only |
| **Null byte in extension** | File upload (Windows) | `shell.php\x00.jpg` — truncation at NUL | UTF-8 assumption |
| **Case-sensitive method routing** | SPA + API | GET works, but POST→patch mapped wrong → auth bypass | Method mapping assumed correct |
| **Time-based parameter sorting** | Sort params | `?sort=name,created_at DESC` — SQL injection in ORDER BY | ORDER BY context |
| **Array-coercion IDOR** | Multi-value params | `?id=1` vs `?id[]=1` — different parsing in backend | Type casting assumed |

## Multi-Surface & Chained

| Vector | Surface 1 → Surface 2 | Impact | Scanner Miss |
|--------|----------------------|--------|--------------|
| **SSRF → LFI** | PDF generator fetches URL → `file:///etc/passwd` | Internal file read via SSRF scheme | Scheme testing limited |
| **SSRF → Cloud metadata → RCE** | SSRF to `169.254.169.254` → IMDSv1 → signed request → Lambda RCE | Full account compromise | Requires IMDSv1 |
| **SSTI → SSRF** | Template renders `{{ ''.__class__.__mro__[1].__subclasses__() }}` → find request class → make request | Out-of-band SSRF from template | Single-vector focus |
| **XSS → IDOR** | Stored XSS in profile → `fetch('/api/users/'+id)` → steal token → access other user | Data exfil via JS | XSS is proof, IDOR is impact |
| **Host-header → Password reset** | Poisoned reset link at `http://attacker.com/reset` → token on attacker domain | Account takeover | Host-header often tested in isolation |
| **Subdomain takeover → OAuth ATO** | Takeover `oauth.subdomain.com` → set redirect_uri to `https://attacker.com/callback` | Auth-code theft → account takeover | Requires wildcard subdomain |
| **WebSocket → CSRF** | WS upgrade on state-changing GET endpoint | Forge WebSocket connection | WS endpoints rarely CSRF-tested |

## How to Use

1. When a standard vector is blocked or yields info, check this bank for
   **protocol-level** or **platform-specific** alternatives.
2. For chained vectors: confirm surface 1 independently, then use it to reach surface 2.
3. Track successful unconventional vectors in `ALREADY_REPORTED.md` with
   `vector_type: unconventional` flag for future decay tracking.

## Scanners Miss These Because

- They assume HTTP/1.1
- They don't chain across surface types
- They ignore rarely-tested headers
- They assume single decode
- They don't run in browser context
- They don't test platform-specific behavior (Windows paths, LB headers)
- They focus on injection, not behavioral anomalies
