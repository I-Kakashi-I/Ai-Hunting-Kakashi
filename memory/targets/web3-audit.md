# Web3 / Smart Contract / Meme-Coin Audit — vuln-class knowledge base

> Distilled 2026-11-09 from skills2 corpus + writeups corpus. Reference material only —
> NOT a confirmed finding. Promote any specific instance through the normal Exploitability
> Gate (AGENTS.md §10) before reporting.

## Attacker Model

Two distinct sub-domains share this file. **DeFi protocol audit** (Immunefi-style): the bug
classes are accounting desync, access control, incomplete code paths, off-by-one, oracle
manipulation, ERC4626 vault attacks, reentrancy, flash-loan attacks, signature replay, and proxy
upgrade issues — all exploitable for direct economic drain. **Meme-coin / token audit**
(rug-pull due diligence): the bug is almost always a *retained privilege* (mint, freeze,
blacklist, fee-setter, LP-removal) that the deployer can abuse post-launch. Pre-dive kill
signals matter a lot here — large audited protocols rarely yield, and most "rug vectors" on an
unlaunched token are pre-rug warnings (informational), not an exploitable bug in a deployed
contract.

## Testing Checklist — DeFi protocol audit

1. Pre-dive kill signals: TVL < $500K → skip; 2+ top-tier audits (Halborn/ToB/Cyfrin/OZ) on a
   simple protocol → bugs likely already found; `max_realistic_payout = min(10% × TVL,
   program_cap)` — skip if < $10K. Read the existing audit's scope-exclusion section for what
   they explicitly *didn't* cover (oracles, governance, off-chain, frontend, admin path).
2. **The one rule:** read all sibling functions. If `vote()` has a modifier, check `poke()`,
   `reset()`, `harvest()` — the missing modifier on the sibling is the bug (explains ~19% of all
   Critical findings).
3. Accounting desync: find all `totalSupply`/`totalShares`/`totalAssets`/`totalDebt` variables;
   for every early `return` in a claim/redeem path, ask which state updates in the normal path
   get skipped.
4. Access control: `_requireOwned` (existence check) vs `ownerOf`/`_isApprovedOrOwner` (ownership
   check) — confusing the two lets an attacker act on tokens they don't own. Check every
   `modifier` body for `if (...) { _; }` without an `else revert` (silent pass-through for the
   wrong branch). Check every `function initialize(...)` for a missing `initializer` modifier /
   `_disableInitializers()` in the constructor.
5. Incomplete code path: list every state change in the "add/create/open" function, then verify
   the corresponding "update/cancel/withdraw" function reverses each one — including token
   refunds, not just state flags.
6. Off-by-one: for every `if (A > B)` ask "what happens when `A == B`?" — check period/epoch
   boundaries, loop breaks, array index (`i <= length` should be `i < length`), and rounding
   that can produce a 0 output that should be non-zero.
7. Oracle: missing staleness check on Chainlink `latestRoundData` (no `updatedAt` comparison),
   missing confidence-interval check on Pyth (`p.conf` ignored), TWAP window too short
   (< 1800s is flash-loan-manipulatable), single-source oracle with no fallback/agreement check.
8. Reentrancy: external call (`.call{value:...}`, `safeTransfer`) before the matching state
   update (CEI violation) — check single-function, cross-function, cross-contract, AND
   read-only reentrancy (a view function returning stale mid-transaction state).
9. Signature replay: does the signed hash include a nonce AND `block.chainid` AND the contract
   address? Missing any one = cross-tx or cross-chain replay.
10. Proxy: storage-collision between proxy and implementation slots; uninitialized
    implementation callable directly (call `initialize()` on the implementation, then
    `upgradeTo()`); `delegatecall` to a caller-supplied address.
11. 2026 additions: EIP-1153 transient-storage read-after-external-call desync; EIP-7702
    (Pectra) EOA re-delegation replay; ERC-4337 paymaster sponsorship abuse without a strict
    sender allowlist; ZK-rollup proof-replay/sequencer-censorship edge cases; LST/LRT depeg where
    liquidation logic assumes a 1:1 peg.

## Testing Checklist — Meme-coin / token rug audit

1. Hard kills (skip immediately): unverified contract; deployer with a rug-pull history; token
   age < 1hr with no known team; Solana mint/freeze authority retained with no cap; Token-2022
   transfer hook with a mutable hook program; permanent-delegate extension present.
2. **The one rule:** check all authorities and owner functions — the retained authority IS the
   rug vector (mint, blacklist, fee-setter, LP-removal, authority abuse).
3. Grep for the 8 token-specific bug classes (hidden mint, honeypot/transfer restriction, fee
   manipulation, LP drain, bonding-curve manipulation, Solana authority retention, fake
   renounce, sandwich-amplification-by-design) — see Technique Library.
4. Solana on-chain checks with no source needed: `mint_authority`/`freeze_authority` should be
   `null`; LP burned (sent to `1111...1111`) or locked in a verified locker with no
   shorten-permission backdoor; top-10 holder concentration < 30% excluding pools.
5. Honeypot triage: simulate buy (should succeed) → simulate transfer to a second wallet (often
   fails on a honeypot) → simulate sell from the original wallet (fails or >50% tax) → simulate
   sell from a team-controlled wallet (succeeds — the giveaway).
6. LP-lock badges on DexScreener are marketing, not proof — read the actual locker contract for
   unlock date, lock owner, and any shorten-permission.

## Technique / Payload Library

```bash
# DeFi — sibling-function comparison
grep -rn "function vote\|function poke\|function reset\|function update\|function claim\|function harvest" contracts/ -A2

# DeFi — reentrancy
grep -rn "\.call{value\|safeTransfer\|transfer(" contracts/ -B10 | grep -v "require\|revert"

# DeFi — oracle staleness
grep -rn "latestRoundData" contracts/ -A5 | grep -v "updatedAt\|timestamp"

# Meme-coin — hidden mint (EVM / Solana)
grep -rn "function mint\|_mint(\|_balances\[.*\] +=" src/ --include="*.sol"
grep -rn "MintTo\|mint_to\|mint_authority" src/ --include="*.rs"

# Meme-coin — honeypot
grep -rn "blacklist\|isBlacklisted\|_bots\|maxTxAmount\|tradingEnabled" src/ --include="*.sol"

# Meme-coin — fake renounce
grep -rn "renounceOwnership.*override\|_shadowAdmin\|_backupOwner\|selfdestruct" src/ --include="*.sol"
```

**Foundry PoC skeleton** (required for Immunefi submission — single `forge test` invocation
with explicit `assertEq` on drained balance / minted tokens / corrupted state):
```solidity
import "forge-std/Test.sol";
contract ExploitTest is Test {
    function setUp() public { vm.createSelectFork("mainnet", BLOCK_NUMBER); }
    function test_exploit() public {
        vm.startPrank(attacker);
        // Step 1: setup, Step 2: execute, Step 3: verify
        vm.stopPrank();
        assertGt(token.balanceOf(attacker), INITIAL_BALANCE, "Exploit failed");
    }
}
```

## Known False-Positive Patterns

- A permissive admin function existing is not itself a bug if the program brief explicitly
  excludes "centralization risk" / admin-malice assumptions — read the program's exclusions
  before claiming severity.
- Multisig signers > 5 + timelock > 48h = low rug-pull risk; a finding that requires assuming
  team malice against that setup is low-impact and likely out of scope.
- "The deployer COULD rug" (retained authority observed pre-exploit) is Informational; "the
  contract IS exploitable now" (a live, demonstrated drain path) is reportable — don't conflate
  the two.
- Severity claims must map exactly to the program's own severity matrix (Immunefi gates on %
  of TVL) — never invent a severity tier.

## Evidence Requirements

- DeFi: a passing Foundry test that is a single invocation, forked at a specific block, with
  explicit `assertEq`/`assertGt` proving the economic impact.
- Meme-coin: on-chain authority state (mint/freeze/update authority values), LP-lock contract
  read, and — where claiming honeypot — the buy/transfer/sell simulation triad results.

## Related Writeups

- `miscellaneous-smart-contract-vulnerabilities` — general smart-contract vulnerability
  reference matching this file's DeFi bug-class taxonomy.

## Sources

- `skills2/web3-audit/SKILL.md`
- `skills2/meme-coin-audit/SKILL.md`
