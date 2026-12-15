# Client-Side Request-Signing / Anti-Bot Token Reversal — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

This is not a vuln class by itself — it's the **blocker-resolution step** that sits in front of
one. A request carries a `sign`/`sig`/`hmac`/`nonce`/`X-Sensor-Data` field that Burp Repeater
can't replay (`401 invalid signature` / `403 bot detected`). The signature is the lock on a door;
behind it is almost always an API the program assumed only their own client would reach, so it's
under-tested for IDOR/BOLA/mass-assignment/business-logic. **Reversing the signer is the cost of
admission, never the finding.** Report the bug reached *through* it.

## Testing Checklist — packet-first gate (run this BEFORE opening DevTools Sources)

1. Capture the real request (Burp/mitmproxy, or DevTools Network → Copy as cURL).
2. Replay it **unchanged**. `200`? → it isn't actually signed/validated — skip all reversing,
   go fuzz it directly.
3. Replay the same captured request again 5+ minutes later. Still `200`? → no freshness check;
   the replay window is wide or infinite — that's the finding by itself.
4. Mutate ONE non-signature field, keep the `sign` value as-is. `200`? → the signature doesn't
   cover that field; tamper freely, no reversing needed. `401`? → now proceed to reverse.

Steps 2-4 alone resolve roughly half of "I need to reverse this" assumptions.

## Stage spine (only once step 4 above forces it): locate → recover → runtime → validation → replay

1. **Locate** — trace backward from the signature field: `writer` (line that puts `sign` into
   the body/header/cookie/WS frame) ← `builder` (the HMAC/AES/concat transform) ← `entry`
   (the UI action that kicks it off) ← `source` (what feeds the inputs). Use DevTools
   XHR/fetch breakpoints on the endpoint path, then walk the Call Stack up to the writer frame.
2. **Recover** — de-shell ONLY the layer blocking you (webpack bootstrap, string-array
   obfuscation, worker/postMessage bridge, wasm boundary, JSVMP dispatcher). The black-box
   shortcut beats decompilation 90% of the time: capture `sign(input) → output` pairs at
   runtime, or call the page's own signer function from a breakpoint — you almost never need
   to understand the actual crypto math.
3. **Isolate inputs** — classify every input: `timestamp`/`nonce` (attacker-mutable, regenerate
   per replay), `deviceId` (attacker-mutable, pin one value per session), request `body`/`path`
   (the prize — if sign covers it, re-sign to fuzz IDOR/mass-assignment), `secret key`
   (not mutable — must be *extracted* from the JS bundle/APK if baked in).
4. **Runtime/validation** — if you reimplement the signer, prove equivalence on a *fresh* input
   before trusting it. The two usual breakers: JSON key ordering/separator whitespace, and field
   concatenation order. Diff the pre-hash message string, not just the final digest.
5. **Replay** — build a Python/Burp baseline that signs arbitrary payloads, then pivot
   immediately to the actual bug hunt (IDOR, auth, mass assignment, business logic) on the
   now-reachable endpoint.

## Technique / Payload Library

```javascript
// Reuse the page's own signer instead of reimplementing crypto (grab at a breakpoint)
window.__sign = signFn;
window.__sign({id: 999, ts: Date.now()});   // valid sig for ANY payload you want

// Or hook it to log every real sign(input)->output pair
(function(){
  const orig = CryptoSigner.prototype.sign;
  CryptoSigner.prototype.sign = function(...a){
    const out = orig.apply(this, a);
    console.log('SIGN', JSON.stringify(a), '=>', out);
    return out;
  };
})();
```

```python
# Replay/fuzz once the signer is validated or callable via a headless bridge
import requests, time, uuid
def signed_request(body):
    ts = str(int(time.time()*1000)); nonce = uuid.uuid4().hex
    sig = sign(body, ts, nonce, SECRET)
    return requests.post(url, json=body,
        headers={"X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig})
for victim_id in range(1000, 1100):          # IDOR sweep behind the signature
    r = signed_request({"orderId": victim_id})
```

**Anti-bot tokens (Akamai/DataDome/PerimeterX):** same spine, harder shell. Prefer reuse (grab
one fresh token from a real browser session, replay within its validity window) or a headless
Selenium/Playwright bridge over full SDK reversal — full Akamai v3 sensor-data reversal is a
week-long research effort, out of scope for a single bounty. If the anti-bot itself is
misconfigured (token never expires; token from account A validates account B's requests; the
protected endpoint is also reachable unprotected on a sibling host), report *that* without
reversing anything.

## Known False-Positive Patterns

"I reversed your client signing algorithm" is always N/A on its own. The submittable findings
are specifically: (a) signed request replays unchanged forever — no freshness check (Low/
Medium — replay-attack window); (b) sign omits the endpoint/payload, so requests can be forged
without the secret (Medium/High — request forgery, the CoinMate pattern); (c) a hardcoded secret
in the JS bundle/APK lets anyone forge any request (Medium alone, High/Critical chained to
whatever API it unlocks); (d) one user's anti-bot token validates another user's request
(Medium — broken token binding); (e) the actual IDOR/BOLA/mass-assignment/business-logic bug
reached once inside (High/Critical — this is the real prize).

## Evidence Requirements

- The packet-first gate results (steps 1-4) documented explicitly, even when they short-circuit
  further reversing — "replay succeeded unchanged" is itself the evidence for a freshness-window
  finding.
- For a forged-request finding: the request built entirely outside the client (no browser/app
  involved at replay time) plus the downstream bug it reached.
- Never report the reversal method as the finding body — the finding is the endpoint behavior.

## Related Writeups

- CoinMate API (HackerOne, disclosed) — HMAC signature omitted endpoint and payload, enabling
  forged requests without the correct secret. Canonical example of Technique (b) above.
- PerimeterX iOS SDK reversal (public research) — ~1 week full reversal effort; cited as the
  realistic ceiling that argues for token-reuse/headless-bridge over full SDK reversal on a
  single bounty.

## Sources

- `skills2/client-reverse/SKILL.md`
- `skills2/client-reverse/references/browser-js-signing.md`
