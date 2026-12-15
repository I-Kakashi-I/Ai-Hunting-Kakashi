# Race Condition — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-race-condition.md for the full playbook.

## Entry points to check
- [ ] Coupon/gift-card redemption endpoints
- [ ] Account creation / email-verification (double-registration, duplicate-claim)
- [ ] Wallet/balance/credit top-up and withdrawal endpoints
- [ ] OTP/MFA validation endpoints (race the validate call against the attempt counter)
- [ ] Vote/like/upvote counters and any "claim once" reward action
- [ ] Password-reset token generation and consumption

## Quick tests
- [ ] HTTP/2 single-packet attack (send N requests in one TCP packet) to eliminate network jitter
      as a sync variable — use Burp's "send group in parallel (single-packet)" or Turbo Intruder
- [ ] Fallback: 20-50 concurrent requests via Turbo Intruder/race-condition tooling if single-packet
      isn't supported by the target's stack (HTTP/1.1 only)
- [ ] Vary the number of concurrent requests to find the actual window size (2 vs 10 vs 50)
- [ ] Race the SAME action against itself (double-redeem) and DIFFERENT actions against shared
      state (redeem + check-balance simultaneously)

## Red flags that mean "stop and go deep"
- [ ] Any successful action count exceeds the expected limit of 1 (2+ coupon redemptions,
      2+ accounts from one email, balance go negative/over-credited)
- [ ] Response times cluster suspiciously close together for "sequential" requests, suggesting the
      backend isn't actually serializing the critical section

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Apparent double-redemption that's actually two DIFFERENT valid coupons being confused in test
  setup, not a real race — always verify with a single coupon code and clean test data
- Race "window" that only reproduces when testing from a high-latency connection and disappears
  under realistic last-mile network conditions (not reproducible from the attacker's likely network)

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Sources: skills2 `hunt-race-condition/SKILL.md` (built from 12 public reports + James Kettle
> DEF CON 31 "Smashing the State Machine" + RyotaK/Flatt Security 2024 extension), `web2-vuln-classes/SKILL.md`
> §6; writeups index #577-591 + #653 (devanshbatham-awesome-bugbounty-writeups, ngalongc-bug-bounty-reference).

**HTTP/2 single-packet attack — now the default technique, not optional.** Sequential/pipelined
requests lose to modern backends; the single-packet attack collapses the race window from
tens-of-ms network jitter to <1ms by exploiting HTTP/2 multiplexing: open ONE HTTP/2 connection,
send all N requests' HEADERS + all-but-last-byte of body WITHOUT setting END_STREAM, then release
all final 1-byte END_STREAM frames in a single TCP write — TCP coalesces them into one IP packet,
server's H2 parser dispatches all N in the same scheduler tick.
- Turbo Intruder template: `engine=Engine.BURP2`, `concurrentConnections=1`, `requestsPerConnection<=30` (cap without the extension below), `engine.openGate('race1')` buffers then flushes.
- **Verify genuine single-packet delivery** before trusting a negative result: `tcpdump -i lo0 -w race.pcap port 443` → Wireshark, filter `tls and tcp.port==443`, confirm N H2 DATA frames with END_STREAM in ONE TLS record / ONE TCP segment. If you see N segments, your tool is sequencing, not racing.
- **N>30 needed** (PIN/OTP brute-force inside a rate-limit window): RyotaK/Flatt Security "first-sequence-sync" extension (Aug 2024) synchronizes TCP SEQ numbers across multiple connections to land 10,000 requests in 166ms — turns a 200,000-window PIN brute-force into ~100 windows. Reach for this only when N>30 is actually required.
- Prerequisite check: `curl -sI --http2 https://target.com | grep -i "HTTP/2\|h2"`. No h2 ALPN → fall back to `curl --next` parallel HTTP/1.1 pipelining (much wider window, only reliably wins against naive/slow backends).
- **Race-window estimation before building a PoC:** single request → T_single; two sequential → T_seq1/2; two concurrent → T_par1/2. If T_par1≈T_par2≈T_single the backend truly parallelizes (single-packet helps a lot); if T_par2≈T_par1+T_single it serializes (single-packet still beats TCP jitter but wins less). Skip targets with genuine row-level locking/transactions — the estimation step is what filters those out before wasting 2 hours on a PoC.
- **Reporting anti-pattern:** do not claim "race condition" from Burp Repeater "Send group in parallel" alone on HTTP/1.1 — that's millisecond-spread pipelining, not single-packet, and triagers downgrade it on sight. Best-received PoC = Turbo Intruder firing + Wireshark capture showing one-packet sync + N mutually-exclusive successes.

**Bypass ladder against each defense a target might have (change one variable, don't give up at the first "it's protected"):**
- Per-user rate limiting → checked before the action executes; simultaneous requests all pass the check before any is counted.
- Idempotency keys → try omitting the token entirely, or check whether the *uniqueness check itself* has a race window.
- DB unique constraints → catch duplicates AFTER the race; look for partial fulfillment (one succeeds, one 500s, but the side effect from both already landed).
- Short-lived/expiring tokens → pre-stage all requests with valid tokens, release via single-packet so the server processes them in the same scheduler slot before expiry logic runs.
- Queue-based serialization → multiple workers/queues can pick up duplicate messages under load; overwhelm the queue during the window.
- App-layer mutex/locks → don't share across app servers in a distributed deployment; hit different load-balanced nodes/CDN edges to dodge an in-process lock.
- "Already used" application-code checks → check and update are separate ops; only a true atomic `UPDATE ... WHERE used=false RETURNING id` (not an app-level `if`) actually prevents the race.

**Real disclosed-report shapes worth re-testing on every target** (full detail + CVE/report links in skills2 `hunt-race-condition/SKILL.md`):
- GitLab CVE-2022-4037 — concurrent email-change requests to two different addresses; the confirmation token built before persistence misroutes to the wrong address (Devise/Rails token-before-persist root cause). Flagship Kettle case study.
- Worldcoin World ID — ~20 parallel requests against `canVerifyForAction` (array append, no DB lock) → one-human-one-action bypass, $3,000.
- Stripe — promo-code redeemed past limit via two simultaneous payment-link tabs, $250; separately, Connect fee-discount redeemed many times via non-atomic check-then-decrement, $5,000.
- Reverb.com — gift-card balance credited N× by racing `POST /gift_cards/redeem`, $1,500 (foundational/widely-cited case).
- Cosmos/Starport faucet — simultaneous `/faucet/transfer` double-mint, CVSS 9.3, $5,000.
- InnoGames — race the email-activation endpoint with the same one-time token before `token_used` commits → reward granted on every winning request (transaction isolation too low), $2,000.
- RyotaK/Flatt — 10,000-request single-packet PIN brute-force in 166ms (see technique above).
- nopCommerce CVE-2024-58248 — two parallel `POST /checkout/PlaceOrder` both applying the same gift card; both orders complete, card debited once (versions <4.80.0).
- Writeups corpus (generic, mine for technique not figures): "Hacking Banks With Race Conditions", "Chaining improper authorization to Race Condition to harvest credit card details", "Race condition bypassing team limit", "Race condition that could result to RCE" — pattern across all: an authz/business-logic bug ALONE was low-severity until chained with a race to multiply the effect or hit an otherwise-unreachable state.

**Gate 0 — ask before writing anything up:** (1) What can the attacker DO right now — screenshot/log proof the same one-time action succeeded >1x? (2) What does the victim concretely LOSE — financial/integrity/security harm, not just "counter went up"? (3) Reproducible in ~10 min from a fresh account, ≥3/5 attempts — if it needs perfect timing you can't control, the exploitability claim is weak.

Cross-refs: `memory/targets/business-logic.md` (race is the concurrency arm of state-machine abuse), `memory/targets/account-takeover.md` (email-change/password-reset races → persistent ATO), `memory/targets/http-smuggling.md` (h2.cl multi-frame variant when front-end is h2, back-end is h1.1).

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: fdzdev.medium.com "Guide to Identifying and Exploiting TOCTOU Race
> Conditions in Web Applications" (reconstructed via proxy — general methodology
> guide, not a single-target narrative).

- **Hunt the check/use gap, not the vuln-class name.** Scan for the *shape*: any
  workflow split into a separate verify-step and act-step — single-use tokens/codes
  (password reset, email confirmation, coupon/promo/referral codes), state-changing
  actions with limits (discount application, reward claim, fund withdrawal, loyalty
  point redemption), or multistep "init" + "confirm" API pairs.
- **Manual repetition before automation (cheap smell test):** repeat the action a few
  times by hand and watch for inconsistent response timing, duplicate identifiers (two
  orders/tokens/redemption records sharing a value), or log/error output implying a
  duplicate state was reached even though the UI showed one success — decide a feature
  is worth burst-testing from these signals before firing concurrency tooling blind.
- **Synchronization quality determines whether a racy endpoint reads as "secure."**
  Burp Intruder Pitchfork mode can produce false negatives on a genuinely racy endpoint
  simply from insufficient request simultaneity — escalate through Turbo Intruder →
  Repeater group-send / HTTP/2 single-packet attack → last-byte sync before concluding a
  surface resists races. Start at ~10-20 concurrent requests and scale deliberately
  (avoids crashing the target / tripping WAF bans) rather than blasting hundreds
  immediately.
- **Server-side state is the only valid confirmation.** Multiple 200 responses at the
  HTTP layer is not proof — verify the actual record (balance, redemption count,
  token-account binding) shows the duplicated effect, and repeat the run since race
  outcomes are inherently non-deterministic (a single success isn't proof, a single
  failure isn't proof of absence).
