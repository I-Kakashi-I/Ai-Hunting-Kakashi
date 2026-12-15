# gRPC — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
gRPC services are built on the assumption that "internal" backends can trust any caller that
reaches them — auth is enforced at the edge proxy (Envoy/grpc-gateway/mesh sidecar), not
per-method at the backend. Once an attacker reaches the backend directly (exposed port, SSRF,
proxy bypass, or a transcoded REST/JSON route), that trust assumption collapses. The other crown
jewel is server reflection: it hands over the full service/method/message catalog without source
code, turning a black-box target into a near-white-box one.

## Testing Checklist
- [ ] Fingerprint: scan common ports (50051 native, 443/8443 via TLS+ALPN h2, 9090/8080 h2c,
      6565, 9000). Confirm ALPN negotiates `h2` (`openssl s_client -alpn h2`). A bogus-method POST
      returning a `grpc-status` trailer (even `UNIMPLEMENTED`=12) confirms gRPC transport.
- [ ] Enumerate via reflection (`grpcurl ... list`, then `list <service>`, `describe <method>`).
      Grep the catalog for `admin|internal|debug|secret|impersonate|exec|migrate|reset|delete`.
- [ ] Call sensitive methods with NO auth metadata — interpret the `grpc-status` code, not just
      "bytes came back": `OK`=finding, `Unauthenticated(16)`/`PermissionDenied(7)`=authz works
      (not a finding), `Unimplemented(12)`=wrong path, `InvalidArgument(3)`=reached+parsed, retry
      with a better payload.
- [ ] IDOR: iterate an enumerable id field across a `GetX`-style method with the same low-priv
      token.
- [ ] Trust-boundary bypass: forged/alg=none bearer in `authorization` metadata; backend-trusts-
      proxy headers (`x-user-id`, `x-tenant-id`, `x-forwarded-for`, `x-internal-request`,
      `x-envoy-internal`) sent DIRECTLY to the backend port AND through the public proxy — only
      the latter is exploitable for real users; binary metadata smuggling via `-bin`-suffixed keys
      (base64-decoded server-side, sometimes missed by auth middleware that only inspects text
      metadata).
- [ ] Proto/descriptor leakage (repo search for `syntax = "proto3"`, `swagger.json`,
      `descriptor.pb`) to rebuild a descriptor set and drive reflection-off targets via
      `grpcurl -protoset`.
- [ ] gRPC-Web / grpc-gateway / Connect transcoding — the REAL external attack surface in most
      deployments. Hit transcoded REST/JSON routes directly; confirm each returns `OK` with
      sensitive data AND is reachable as an unauthenticated/low-priv user, not just from inside
      the mesh.
- [ ] HTTP/2 Rapid Reset (CVE-2023-44487) — **authorization-gated, do not run without explicit
      written permission**. Prefer version-fingerprinting the HTTP/2 stack over flooding; a
      benchmark "slowdown" with `ghz`/`h2load` is NOT proof (those are load benchmarkers, not
      rapid-reset testers — they never interleave HEADERS + immediate RST_STREAM).

## Technique / Payload Library
```bash
grpcurl -plaintext $TARGET:50051 list
grpcurl -plaintext $TARGET:50051 describe admin.AdminService.DeleteUser
grpcurl -plaintext $TARGET:50051 -d '{}' admin.AdminService/ListUsers
grpcurl -plaintext $TARGET:50051 -H "x-user-id: 1" -d '{}' internal.InternalService/GetSecrets
grpcurl -plaintext $TARGET:50051 -H "auth-token-bin: $(printf admin|base64)" -d '{}' admin.AdminService/GetConfig

# grpc-gateway REST transcoding (no gRPC client needed)
curl -s -X POST "https://$TARGET/v1/admin/users:list" -H 'content-type: application/json' -d '{}'
curl -s -X POST "https://$TARGET/admin.AdminService/ListUsers" -H 'content-type: application/json' -d '{}'

# Connect protocol (plain JSON, unary, no framing)
curl -s "https://$TARGET/user.UserService/GetUser" -H 'content-type: application/json' \
  -H 'connect-protocol-version: 1' -d '{"user_id": 1}'
```

## Known False-Positive Patterns
- Reflection / `grpc.health.v1.Health` reachable is, by itself, Low/Medium info disclosure — many
  vendors ship this by design. The finding is the *sensitive* method you can then call without
  auth.
- A non-empty gRPC response can still be an error frame — always check the `grpc-status` trailer
  explicitly (`grpcurl -v`), never just "did bytes come back."
- A bug reachable only via an internal port you found through SSRF/port-scan is real but its
  severity depends on proven external reachability — state exactly how an attacker reaches it.
- For metadata-spoofing, prove the PUBLIC proxy forwards the spoofed header unstripped — a hit
  only on the bypassed backend port is not evidence the real edge is vulnerable.

## Evidence Requirements
- `grpcurl -v` output showing the method call AND the `grpc-status: 0 (OK)` trailer with
  populated, sensitive response data.
- For metadata-spoofing/impersonation: one capture through the backend port directly, one through
  the public-facing proxy with the same spoofed header, showing both succeed.
- For transcoder bypass: the REST/JSON request/response pair plus proof the caller had no
  privileged token.

## Related Writeups
No dedicated gRPC writeup found in the current corpus — cross-reference `idor.md` (id-enumeration
methodology transfers directly) and `ssrf.md` (blind SSRF via a URL-accepting RPC argument).

## Sources
skills2/hunt-grpc/SKILL.md.
