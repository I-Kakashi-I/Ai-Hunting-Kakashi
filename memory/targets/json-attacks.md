# JSON Parser / Structure Attacks — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
JSON body-accepting endpoints (login, registration, profile update, any API consuming
`Content-Type: application/json`) are parsed by a chain of libraries (framework deserializer →
validation layer → ORM/business logic) that frequently disagree on edge cases. The attack
surface here is NOT injection in the SQLi/XSS sense — it's **type confusion, parser-disagreement,
and structural abuse** that causes auth bypass, validation bypass, DoS, or leaks internal error
detail. This is the structural layer underneath `mass-assignment.md` (field-level) and
`api-misconfig.md` (prototype pollution via JSON merge) — use this file for the raw
parser-level probe matrix before deciding which specific class the anomaly belongs to.

## Testing Checklist
1. Baseline the normal login/update request shape, then systematically vary TYPE per field
   while keeping structure valid JSON — this alone surfaces most backend assumptions:
   - number instead of string, boolean instead of string, null, array-wrapped scalar
     (`["admin"]`), object-wrapped scalar, nested object where a scalar is expected.
2. Vary STRUCTURE while keeping types sane:
   - duplicate keys (`{"login":"admin","login":"user",...}` — which one does the parser/the
     framework/the downstream consumer pick? Mismatches between layers are the bug),
   - missing key entirely, empty key `""`, extra unexpected key, swapped key/value shape,
   - array-of-scalar vs scalar for the SAME field: `username=admin` vs `username[]=admin` vs
     `username[0]=admin` vs repeated `username=admin&username=admin` — different frameworks
     resolve array-shaped params differently; this is a classic auth-logic bypass vector,
     especially on `delete`/`filter`/array-expecting endpoints that silently coerce.
3. Malformed-but-close JSON (extra trailing comma, missing colon, extra symbols after the closing
   brace, comments `/* */` which JSON doesn't support) — some parsers are lenient and silently
   drop/ignore the malformed trailing fragment while validation re-reads a DIFFERENT
   interpretation of the body than what was actually processed (parser-disagreement bug class,
   same root cause as HTTP request smuggling but at the body-parsing layer).
4. Encoding/charset edge cases: Unicode escapes (`admin` = "admin"),
   zero-width space/joiner (U+200B/U+200D) inside strings, control characters
   (`\b\f\n\r\t\v\0`), null byte (`admin\0`) — truncation at the null byte is the interesting
   case (backend string functions in C-derived runtimes stop at `\0`).
5. Size/scale abuse: 10,000-character strings/keys, extremely large numbers
   (`12345678901234567890`), deeply nested objects — probe for unbounded parsing →
   memory/CPU DoS, or silent truncation that creates an auth-bypass (e.g. a truncated password
   comparison).
6. Injection-adjacent: HTML/script tags as JSON string VALUES (`"<script>alert(1)</script>"` —
   confirm it is stored/reflected unescaped downstream → chains to XSS, not a JSON bug itself);
   SQL-looking strings as values (`"admin' --"` → chains to sqli.md if the value reaches a query
   unparameterized); JSON-as-a-string-within-a-string (`"{\"injection\":\"value\"}"` — tests
   whether a double-parse occurs anywhere in the pipeline).
7. Numeric-as-string ambiguity: hex (`"0x1234"`), octal (`"\141\144..."`), exponential
   (`"1e5"`, `1e+30`), leading zeros (`"000123"`) — different languages'/libraries' implicit
   coercion of these strings to numbers vary; look for a comparison that treats two
   differently-formatted-but-equal numbers as unequal (or vice versa) as an authz-logic bypass.

## Technique / Payload Library
```json
// Type confusion
{"login": ["admin"], "password": ["password"]}
{"login": {"username": "admin", "password": {"password": "password"}}}
{"login": null, "password": null}
{"login": true, "password": false}

// Duplicate / swapped keys
{"login": "admin", "login": "user", "password": "password"}
{"admin": "login", "password": "password"}

// Array-param coercion (form/query, not just JSON body)
username=admin&username=admin
username[]=admin
username[0]=admin

// Null-byte truncation
{"login": "admin\u0000", "password": "password\u0000"}

// Unicode / zero-width
{"login": "admin", "password": "pass"}

// Malformed-but-parser-tolerant
{"login": "admin", "password": "admin",}          // trailing comma
{/*"login": "admin", "password": "password"*/}      // unsupported comment

// Numeric edge cases
{"login": "0x1234", "password": "0x5678"}
{"login": 12345678901234567890, "password": 12345678901234567890}
```

## Known False-Positive Patterns
- A type-confusion payload returns a generic `400 Bad Request`/validation error — that's correct
  handling, not a finding, UNLESS the error message itself leaks internal detail (stack trace,
  library version, schema field names) worth noting separately as an info-disclosure.
- HTML/script-tag value stored but properly escaped on every render path — not XSS; confirm the
  actual render context before chaining to `xss.md`.
- Duplicate-key behavior that is simply "last key wins" consistently across every layer (parser,
  validator, business logic, audit log) is NOT a bug — the bug is only when layers DISAGREE on
  which value wins.

## Evidence Requirements
- The exact malformed/edge-case JSON body sent + full raw response (status, headers, body),
  and — for duplicate-key/array-coercion bugs — proof that two different layers (e.g. validation
  vs. the actual DB write) resolved the ambiguous input differently.

## Related Writeups
No dedicated JSON-parser-abuse writeup matched writeups/index.md by name; this class is the
underlying mechanism in several already-indexed `authentication-bypass-*` and `idor-*` writeups
where the entry vector turned out to be a type-confused or duplicate-key JSON body — re-check
those writeups' request bodies when this file doesn't have a direct match.

## Sources
- skills2/Json Attack/json.md ("97 JSON Tests for Authentication Endpoints" cheat sheet)
