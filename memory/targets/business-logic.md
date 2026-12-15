# Business Logic — Coverage Checklist

Use this during P3 breadth-first passes. See skills/hunt-business-logic.md for the full playbook.

## Entry points to check
- [ ] Full checkout/cart flow — read every request end-to-end before attacking any single step
- [ ] Coupon/promo code application and stacking behavior
- [ ] Referral/reward/credit systems (double-claim, self-referral)
- [ ] Multi-step workflows (onboarding, KYC, approval chains) — test step-skipping and step-reorder
- [ ] Any quantity, price, or percentage field sent from client and merely echoed/stored server-side
- [ ] Subscription upgrade/downgrade/cancellation and proration logic

## Quick tests
- [ ] Negative quantity or negative price fields in cart/order requests
- [ ] Decimal/fraction overflow on price-per-unit fields (e.g. `0.001` repeated to erode rounding)
- [ ] Apply the same coupon twice concurrently (also see hunt-race-condition)
- [ ] Jump directly to a later step's endpoint, skipping an earlier validation/payment step
- [ ] Swap a client-trusted "total" or "discount" field for an arbitrary value and resubmit

## Red flags that mean "stop and go deep"
- [ ] A final/confirm endpoint doesn't recompute a value that an earlier step merely proposed
- [ ] Any field whose name suggests a derived value (`total`, `discount_percent`, `final_price`)
      is accepted as direct client input rather than recalculated server-side
- [ ] State machine allows reaching a "completed" status without passing through a required gate

## Known false-positive shapes (see memory/FALSE_POSITIVE_DB.md for details)
- Client-trusted field that LOOKS like price but is actually just a display label, re-validated
  against the real server-computed total at the final confirm step
- Coupon "stacking" that works but caps out at a sane server-enforced maximum discount

## Checklist additions from writeups corpus — 2026-11-05

> Distilled from writeups corpus — 2026-11-05 (source: devanshbatham/Awesome-Bugbounty-Writeups, 166 hydrated)

Create/append memory/targets/business-logic.md: ALWAYS test idempotency with 20-200 parallel requests on: promo/coupon redeem, gift-card apply, wallet withdraw/cashout, premium purchase, in-app consumable spend, review/rating create, like/vote, invite send, invite-accept/register, username/handle set, email-confirm, 2FA enrol, add-collaborator. For any success: immediately run the delete-then-rerace loop to prove unbounded impact. Record negative balance as equally reportable as duplicate credit (invariant break). For membership features (groups/channels/shared docs) always probe add+remove fast-loop for 'invisible lingering member' state - information-disclosure P2-P3. For verification flows, always run two-parallel-stream test alternating attacker-owned vs victim-owned destination - email-confirm binding is a classic TOCTOU. Supply-chain hygiene: any pinned git ref of <40 chars in CI/build configs is a finding (DoS; potentially code-substitution via fork object-pool). Peer-to-peer trigger surfaces (invites, share-with-me, call requests, push-prompts) are UI-DoS candidates if unrated and modal-blocking on receiver.

## Additions distilled from skills2 + writeups corpus -- 2026-11-09

> Sources: skills2 `hunt-business-logic/SKILL.md`, `web2-vuln-classes/SKILL.md` §5; writeups index #48-50, #579.

Four canonical code-shape patterns to grep/probe for directly:
1. **Fast-path state-update skip**: a conditional branch that transfers value/grants access and `return`s before reaching the line that marks the resource as consumed (e.g. a coupon-redeem function that pays out inside an `if balance >= amount` branch and only calls `mark_used()` on the *other* branch). Test: redeem once, then redeem again immediately — if it succeeds twice, you found the un-marked branch.
2. **Workflow step-skip via direct URL nav**: `select plan -> add payment -> confirm -> activate`; try hitting `/confirm?plan=premium&skip_payment=true` or any later-step endpoint directly, unauthenticated-by-flow but authenticated-by-session.
3. **Negative/zero/overflow quantity or amount**: `{"amount": -100}` (credits attacker, debits victim), `{"quantity": 0}` (free item), `{"amount": 99999}` on a refund (refunds more than purchased). Also test decimal/fraction erosion (`0.001` repeated) and currency-swap to a low-value currency on the same numeric amount field.
4. **IP-based rate limiting via spoofable headers**: rotate `X-Forwarded-For` / `X-Real-IP` / `True-Client-IP` / `CF-Connecting-IP` per request in a loop — many rate limiters key off the first of these they find instead of the actual connection IP.

Verification-gate bypass pattern (Mozilla Monitor-style): frontend hides a feature behind `if (verified) {...}`, but the backend API accepts the same action without checking verified status at all. Always hit the post-verification endpoint directly with an unverified/freshly-registered session before assuming the gate is server-enforced. Pair with: replaying a valid verification token captured from account A against account B's email-confirm endpoint (token not bound to recipient).

Unauthenticated internal-surface discovery: grep `robots.txt`, `sitemap.xml`, and JS bundles for `/employee/`, `/internal/`, `/staff/`, `/summit/`, `/admin/` -- some platforms (e.g. draft/unpublished Shopify channel storefronts) deploy fully-functional order/checkout flows to an "unlisted" URL with zero auth, discoverable only via JS bundle or link-sharing.

Payment webhook/callback trust: any `/webhook`, `/callback`, `/payment/notify` endpoint that accepts a provider "success" POST -- test whether it validates an HMAC/signature header at all (empty signature, or a captured-and-replayed unmodified webhook to check anti-replay/idempotency). If it accepts an unsigned forged success POST, that is a direct financial-impact finding on its own, independent of any race condition.

Real-world confirmed shapes worth re-testing (writeups #48-50, #579): Facebook ads-account role-bypass (business-logic flaw in role hierarchy, not auth); "steal money from Instagram/Google/Microsoft" class (financial business-logic, usually a missing recompute at a terminal step); Uber Eats free-food (client-trusted discount/total field); race condition explicitly combined with business logic (don't silo these two skill files -- a business-logic finding that looks capped/sane under single-request testing should always get a 20-200 parallel-request retest before being marked low-severity).

Cross-refs: `memory/targets/rate-limiting.md`, `memory/targets/mass-assignment.md`, `memory/targets/registration-flow-abuse.md`, `memory/targets/account-takeover.md`.

## Discovery methodology distilled from writeups corpus -- 2026-11-10

> Source: naufalardhani.medium.com "Business Logic Errors: Price Manipulation...
> at Hoops Indonesia" (reconstructed via proxy — treat wording as approximate).

- **Add-to-cart / checkout is a classic business-logic hotspot** — anywhere
  price/quantity/discount data flows from client to server deserves inspection for
  client-trust issues, even when the body looks "protected."
- **"Encrypted" request bodies are not a dead end — pivot to the client-side JS bundle.**
  If the browser can encrypt a request, the encryption scheme and (often) the key must
  ship in code the attacker can download and read. A failed naive decode (Base64, etc.)
  is a cue to go read the JS, not to abandon the parameter. Client-side crypto is
  obfuscation, not an authorization or integrity control.
- **What confirms real impact:** decrypting the payload to recover price/discount
  fields trusted from the client, then re-encrypting a tampered value with the same
  recovered scheme/key and getting the server to actually process (and ship) the order
  at the manipulated price — a 200 response alone isn't proof; the server-side state
  change (order processed/shipped) is.
- **A vendor's visible new control is not proof of a fix.** Re-test a previously found
  logic flaw whenever the vendor ships a visible change around it (here: added request
  encryption) — verify the new control actually closes the original logic gap rather
  than just re-representing the same trusted client input.
- Generalizes to any app with client-influenced economics fields: discounts, shipping
  cost, quantity-based pricing tiers, currency conversion, coupon stacking.
