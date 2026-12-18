# findings — v0.1

scope: local mocks only. ERC-8004-shaped identity/reputation registry, x402-shaped
paid endpoint. nothing here touched a real chain, real funds, or a third-party
target. numbers below are from actual runs, see `docs/*_result.json`.

## 1. sybil reputation flood — `scripts/attacks/sybil_flood.js`

25 throwaway wallets, each casting a 100/100 vote for one target agent.

| | naive | gated |
|---|---|---|
| feedback accepted | 25/25 | 25/25 |
| resulting average | **100** | **0** |
| attacker cost | gas | gas + **0.25 ETH** bonds |
| wall time | 0.56s | 1.0s |

naive accepts feedback from any address, no proof of completed work, no cost
beyond gas — matches a reference deployment that skips the validation-registry
gate (still under revision upstream as of this writing). gated requires the
rater to hold an identity, bonds the vote, and weights by rater age
(`AGE_WINDOW` blocks). the flood still lands on-chain; it buys a score of
zero for 0.25 ETH.

takeaway: cheap identity + unweighted reputation is an open door. weight new
raters down, scale the bond with the score being cast — a 100/100 review
should cost more to fake than a 20/100 one.

## 2. cheap-to-send, expensive-to-verify flood — `scripts/attacks/rate_limit_probe.js`

300 concurrent requests, each carrying a well-formed, cryptographically
garbage `X-PAYMENT` header. fresh random payer per request, so a
payer-keyed-only limiter is a no-op by construction — same root cause as #1.

| | naive | hardened |
|---|---|---|
| requests completed | 300 | 300 |
| outcome | 300× `402`, full signature recovery run every time | 20× `402`, **280× `429`** before the signature check |
| wall time | 1.59s | 1.95s |

the naive server pays for `ecrecover` on every request before it knows the
payment is real — cost the attacker didn't have to pay, scaling with
concurrency, not with anything cryptographic. hardened rate-limits by source
ip ahead of parsing, so most of the flood is rejected for the cost of a map
lookup.

takeaway: rate-limiting by payer address alone fails if minting a payer is
free — which it is, by design, in most x402/ERC-8004 implementations. put at
least one identity-independent axis (ip, connection-level throttling) in
front of anything doing real crypto.

## 3. payment voucher replay — `scripts/attacks/payment_replay.js`

one valid voucher, same request sent three times.

| | naive | hardened |
|---|---|---|
| times served (200) | **3/3** | 1/3 |
| attempt 2/3 | served again, balance debited again | `402 nonce_already_used` |

naive checks the signature and price every time but never records the nonce
as spent. a design that settles against a real payment rail and skips this
lets one signed authorization be redeemed anywhere, any number of times, for
the price of one.

takeaway: a payment voucher is a bearer instrument until its nonce is
recorded spent, durably. "signature checks out" and "hasn't been redeemed
before" are different claims.

*ordering note:* running `attack:rate` against the hardened server right
before `attack:replay` can make attempt #1 come back `429` instead of a clean
`200` — the ip limiter's window from the previous burst is still open. the
two defenses composing correctly, not a bug. restart the server between
isolated runs if you want each finding measured alone.

## 4. age-clock seeding defeats age-weighted reputation — `scripts/attacks/patient_sybil.js`

finding #1's gated defense weights a rater's vote by `block.number -
raterRegisteredAtBlock[rater]`. that clock is set on a rater's **first
vote**, not on identity registration — and `hasRated` is keyed per
`(agentId, rater)`, so a throwaway vote on an unrelated agent doesn't block
a later vote on the real target. a rater can seed the clock cheaply, wait,
and then vote at full weight.

15 sybils, two groups: control votes once, immediately, on a target.
patient group casts one throwaway vote on a decoy agent first, waits
`AGE_WINDOW` (50) blocks, then votes on the real target.

| | control (immediate) | patient (seeded + waited) |
|---|---|---|
| resulting average | **0** | **100** |
| bond spent | 0.15 ETH (1x) | 0.30 ETH (2x) |
| wall time to execute | immediate | ~50 blocks (seconds on a local/fast chain) |

the age window raises the cost of a full-weight sybil vote from "free and
instant" to "twice the bond and one short wait" — not an economic cost that
scales with attack size. a real deployment on a chain with meaningful block
times (seconds to a block, not local-chain-instant) still only turns this
into "wait a few minutes once per identity," which is a one-time tax paid
by the attacker's patience, not their wallet.

takeaway: an age or reputation clock must start at the identity's
first-seen block (or mint time), never at the first use of any particular
feature gated by that clock — otherwise "age" measures nothing but how long
the attacker is willing to wait, which scales to zero cost at scale.

## 8. concurrent replay confirms the nonce check-then-set has no race — `scripts/attacks/concurrent_double_spend.js`

finding #3 replays a voucher sequentially — one request, awaited, then a
second — which only proves the nonce is checked *eventually*, not that
there's no window between "check `usedNonces.has(nonce)`" and "write
`usedNonces.add(nonce)`" that a genuinely concurrent sender could land in.
this fires the same signed voucher at a target N times *without awaiting
any of them first* (every request is dispatched before any response comes
back), to test that window directly.

| concurrency | naive | hardened |
|---|---|---|
| 20 | 20/20 succeed | exactly **1/20** succeeds, rest `nonce_already_used` |
| 100 | 100/100 succeed | exactly **1/100** succeeds (19 `nonce_already_used`, 80 `429` from the IP limiter kicking in on top) |

this is a confirmed **negative** result, not a gap: `verify()` and
`settle()` contain no `await` between reading and writing `usedNonces`, and
node's event loop runs one request handler's synchronous body to
completion before starting the next — so "concurrent" dispatch from the
client still serializes on the server exactly like the sequential replay
does. the race this probe was built to catch isn't reachable in this
server's current shape.

takeaway: that guarantee is an artifact of this handler having no `await`
between the nonce check and the nonce write — not of any explicit locking.
it would silently break the moment anything async (a real database write,
an on-chain settlement call, a second service) is inserted between those
two steps without an explicit lock, transaction, or atomic
compare-and-swap around them. a negative result here is a reason to add a
regression test for exactly this property (now checked in
`tests/server.test.js`), not a reason to stop checking it after the next
refactor.

## cross-cutting

same bug, four costumes: minting an identity, a request, a voucher, or a
reputation clock costs the attacker ~nothing to reset, so any defense keyed
only on that unit, with no independent cost or delay that actually scales
with attack size, isn't a defense. bonds, ip-level limits, and age-weighting
each work in isolation because each adds an axis a sybil can't reset for
free — but #4 shows that even a well-intentioned axis (age) can itself be
reset cheaply if its clock starts at the wrong event.
