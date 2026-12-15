# WebSocket Security — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model
WebSocket apps authenticate the HANDSHAKE and then often trust every subsequent frame — the
socket becomes an unauthenticated channel after the initial 101. Separately, when the handshake
itself authenticates via an ambient cookie with no per-connection token and no Origin enforcement,
any cross-site page can open the socket AS the victim (Cross-Site WebSocket Hijacking, CSWSH) —
this is the WS analogue of CSRF and needs the same three ingredients CSRF does.

## Testing Checklist
- [ ] Discover endpoints: grep JS for `new WebSocket|io\(|socket\.io|SockJS|signalr|Phoenix\.Socket`,
      probe `/ws`, `/socket.io/`, `/cable`, `/signalr` for a 101/handshake response.
- [ ] CSWSH — confirm all THREE conditions together before claiming it: (a) handshake auth is an
      ambient cookie, (b) NO per-connection token anywhere (URL, sub-protocol, first frame),
      (c) server does not enforce Origin. A bare 101 from a foreign Origin is a candidate, not a
      finding — many servers accept the upgrade then send nothing or close on the first
      authenticated frame.
- [ ] Per-message auth: connect with no cookie, or a low-priv session, and send privileged frames
      (`{"action":"deleteUser","userId":999}`, `{"type":"getAdminPanel"}`) — validate a REAL
      server-side effect, not just "accepted."
- [ ] Replay of signed frames: capture a signed message (`{"type":"payment","amount":100,
      "signature":"..."}`) and test (a) time-window bypass — replay after expiry, (b) session
      bypass — replay user A's signed frame in user B's session.
- [ ] State-machine bypass: connect and immediately send a late-stage message
      (`place_order`) skipping required prior steps (`authenticate`, `verify_balance`).
- [ ] WS-layer rate-limit evasion: send 100s of identical/high-volume messages/sec — does the
      server throttle, 429, or close? If it processes all, this can abuse business logic directly
      (many small payments bypassing an amount cap).
- [ ] Message tampering (financial/game/checkout): edit `price`, `amount`, `userId` in-flight in
      Burp's WebSockets history; confirm the tampered value PERSISTS server-side via a REST/order
      API or a fresh socket — the UI often echoes your own frame back optimistically, which is not
      proof.
- [ ] socket.io/SignalR/Phoenix namespace & room authz: join a privileged namespace with the
      CORRECT protocol-level CONNECT packet (`40/admin,` — NOT a `?nsp=` query param, which is
      silently ignored), then emit an EVENT (`42/admin,["join",{"room":"user_999_private"}]`).
      Finding = receiving `42` event frames with another user's/tenant's data, not just a `40`
      namespace ack.
- [ ] Handshake-layer Upgrade smuggling (NOT frame smuggling — frames are never re-parsed as HTTP
      once a socket is open): toggle ONE handshake variable at a time (bad `Sec-WebSocket-Version`,
      `Connection: keep-alive` mismatch) comparing front-proxy vs. origin behavior for a desync
      that lets you tunnel arbitrary HTTP past front-end WAF/authz.

## Technique / Payload Library
```bash
# Handshake probe
curl -sI -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" \
  -H "Sec-WebSocket-Key: $(head -c16 /dev/urandom | base64)" "https://$TARGET/ws"

# CSWSH probe (candidate only — browser PoC is the real proof)
wscat -c "wss://$TARGET/ws" --header "Origin: https://evil.com" --header "Cookie: session=YOUR_SESSION"
```
```html
<script>
var marker = "CSWSH-" + Math.random().toString(36).slice(2);
var ws = new WebSocket("wss://TARGET/ws");
ws.onopen = () => ws.send(JSON.stringify({type:"subscribe", channel:"user_notifications", _m:marker}));
ws.onmessage = e => { /* exfil e.data to OAST/Collaborator to prove receipt out-of-band */ };
</script>
```

## Known False-Positive Patterns
- A completed 101 from a foreign Origin, alone, is NOT CSWSH — verify data RECEIVED belongs to a
  genuinely different account using a planted unique marker, and exfil to Collaborator/OAST so
  receipt is recorded out-of-band.
- A privileged frame that is accepted but silently ignored (no state change) is not a finding —
  re-run as a plain unauthenticated client to rule out "broadcast to everyone harmlessly."
- A tampered value only reflected back in the UI's own echo is not proof — confirm persistence via
  an independent channel (REST API, fresh socket).
- If a per-connection token rides the handshake (URL param, sub-protocol, first frame), CSWSH is
  NOT cross-site exploitable regardless of Origin handling — downgrade/drop.
- Typing an HTTP request into an open `wscat` session tests nothing — WS frames are never
  re-parsed as HTTP; smuggling only exists at the handshake, before frames exist.

## Evidence Requirements
- CSWSH: attacker-origin PoC HTML opened with a DIFFERENT logged-in victim account, receiving that
  victim's data (verified via planted marker), exfiltrated to Collaborator/OAST.
- Per-message auth / tampering: before/after state via a second channel (REST API) proving a real
  server-side effect, not merely a 200/ack.
- Namespace/room bypass: captured `42` EVENT frames containing another user's/tenant's data.

## Related Writeups
`cross-site-scripting-xss-exploiting-websocket-application-wide-xss.md`,
`cross-site-request-forgery-csrf-exploiting-websocket-application-wide-xss-and-cs.md`,
`direct-object-reference-idor-trello-bug-bounty-the-websocket-receives-data-when.md` — WS channel
leaking data meant for a different user/state, same root pattern as namespace/room authz bypass.

## Sources
skills2/hunt-websocket/SKILL.md, writeups/index.md grep.
