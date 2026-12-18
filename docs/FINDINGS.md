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

## 5. deleted voucher fields silently drop out of the signed payload — `scripts/attacks/voucher_fuzz.js`

`canonical()` builds the signed payload by destructuring named fields off the
voucher object: `{ payer: v.payer, ..., nonce: v.nonce, expiresAt: v.expiresAt }`.
when a field is deleted from the voucher before signing, that destructuring
reads back `undefined`, and `JSON.stringify` silently omits any key whose
value is `undefined`. the result: a voucher missing a required field signs
and verifies identically to one that never needed the field in the first
place. two concrete, independently exploitable cases, both reproduced live
against naive and hardened:

| case | naive | hardened |
|---|---|---|
| `nonce` deleted before signing | **200** | **200** |
| `expiresAt` deleted (ttl set so far negative the voucher would already be stale) | **200** | **200** |

the nonce case: `usedNonces.has(voucher.nonce)` checks membership of
`undefined` in the set, which is false until the *first* no-nonce voucher is
ever served — so hardened's whole replay defense (finding #3) has a one-time
bypass per server lifetime baked in, reachable without forging anything,
just by omitting a field.

the expiresAt case is worse and stands on its own: `Date.now() >
voucher.expiresAt` is `Date.now() > undefined`, which is `false` for any
timestamp — not sometimes, structurally always. a voucher with no
`expiresAt` field cannot expire. this held even when the voucher's own ttl
was set to -999,999,999 ms, i.e. it would already have been stale at the
moment of signing had the field survived.

negative controls in the same probe (`resource` with a trailing slash or
trailing whitespace) were correctly rejected on both servers — `resource`
is checked by `!==` against the literal request path, not reconstructed
through `canonical()`, so it has no equivalent gap. that asymmetry is the
point: any field that participates *only* in the signed payload and is
read back after JSON parsing, with no explicit "this key must be present"
check, inherits this bug. `resource` survives by accident of also being
checked directly; `nonce` and `expiresAt` do not.

takeaway: never let a required field's absence be indistinguishable from
`undefined`. validate voucher shape (every required key present, with the
expected type) *before* computing `canonical()` and *before* using any
field's value in a security check — don't let "the signature verifies" and
"the field was actually present" be conflated into one condition. this is
the same bug as finding #4 wearing a third costume: a state a defense
depends on (a used-nonce set, an age clock, and here, field presence) can
be slipped past for free when nothing independently enforces that the
state was actually established.
## 6. staying under the burst threshold defeats "rate limiting" as an abuse-size control — `scripts/attacks/rate_limit_trickle.js`

finding #2 shows the hardened server's windowed ip/payer counter stops a
*burst* (25 requests fired at once). this probe asks a different question:
what if the attacker already knows the published thresholds (`RATE_MAX=20`,
`RATE_WINDOW_MS=10000`) and simply never exceeds them?

paced at 15 req / 10s per target (strictly under `RATE_MAX`) for a sustained
run:

| | naive | hardened |
|---|---|---|
| requests sent | 12 | 12 |
| 429 rate | 0% (no limiter exists) | **0%** |

every request was rejected for an unrelated reason (garbage signature, by
design — this probe measures rate-limit behavior, not payment success), and
on hardened, none of them were rejected *for being rate-limited*, despite
the run having no natural stopping point: an attacker who paces at
14.9/10s indefinitely accumulates unlimited total requests, 429-free,
forever.

this is not a bug in the counter — it is counting correctly and enforcing
exactly the threshold it was configured with. the gap is one level up: a
fixed per-window cap bounds *burst rate*, not *total abuse volume* over an
unbounded run, and nothing in this design distinguishes "occasional
legitimate retries" from "an attacker who read the docs and stays one
request under the line."

takeaway: a rate limiter's published threshold is itself attacker-facing
information once the attacker can observe 429 vs not. sizing `RATE_MAX`
without a complementary long-window or cumulative cap (e.g. a second,
looser counter over a much longer window, or a decaying reputation score
per identity) only ever bounds how *fast* abuse can land, never how *much*
of it lands over time.
## 7. NaN-amount voucher: free service plus permanent ledger corruption — `scripts/attacks/amount_boundary_probe.js`

`voucher.amount` is used in three unguarded numeric comparisons:
`amount < PRICE`, `balanceOf(payer) < amount`, and (in `settle()`)
`balanceOf(payer) - amount`. a non-numeric `amount` such as the JS string
`"not-a-number"` coerces to `NaN` the first time it's compared, and `NaN`
compares `false` against *everything* — so neither rejection check fires,
and the subtraction in `settle()` sets the payer's stored balance to `NaN`.

zero, negative, and `Infinity` amounts are all correctly rejected as
`insufficient_amount` (`<` against `PRICE` works normally for real numbers).
only the non-numeric case breaks the check, on both naive and hardened:

| case | naive | hardened |
|---|---|---|
| `amount=0` / `-1` / `Infinity` | 402 `insufficient_amount` | 402 `insufficient_amount` |
| `amount="not-a-number"` | **200**, balance → `NaN` | **200**, balance → `NaN` |
| follow-up normal payment (amount=500) from the same, now-corrupted wallet | **200** (still free) | **200** (still free) |

the corruption is not a one-off glitch: a second, perfectly well-formed
voucher for 500 units from the same wallet is *also* served for free,
because `balanceOf(payer) < amount` is still `NaN < 500` → `false` forever
after. the account doesn't just get one free request — it becomes
permanently unbillable.

detection footgun worth flagging on its own: `JSON.stringify(NaN)`
serializes to the JSON literal `null`, since `NaN` isn't valid JSON. an
earlier version of this probe checked `Number.isNaN(balanceAfter)` on the
value read back from the debug endpoint over HTTP and always got `false` —
silently reporting "no corruption" on every run, because the deserialized
value is `null`, never literally `NaN`. the fix is checking for `null`, not
`Number.isNaN`; the broader lesson is that round-tripping a suspect numeric
value through JSON before asserting on it can hide the exact failure the
assertion exists to catch.

takeaway: validate that `amount` (and any field feeding an arithmetic
operation, not just a comparison) is a finite number — `typeof amount ===
"number" && Number.isFinite(amount)` — *before* it reaches any comparison
or arithmetic, not after. `<` and `-` both silently tolerate `NaN` by
design in JavaScript; neither one is a type check, and nothing here was
relying on them to be.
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
## 9. HTTP Basic Auth alone provides zero brute-force protection — `scripts/attacks/basic_auth_bruteforce.js`

not a protocol-specific finding like the other eight — this one is about
the operational perimeter these protocols get deployed behind. a bare
`basic_auth { user hash }` block (e.g. in Caddy) answers every failed
attempt with a plain `401` — no delay, no lockout, no attempt counter, no
signal of any kind that distinguishes attempt #1 from attempt #10,000.

safety note: this script defaults to spinning up its own local, throwaway
mock server (seeded with a deliberately weak password, for measurement
only) and never touches a real deployment unless `TARGET_URL` is
explicitly overridden by the operator — at which point it is entirely on
the operator to only point it at infrastructure they own, in a
non-production configuration.

| | result |
|---|---|
| wordlist | 10 common/weak passwords |
| concurrency | 10 |
| found | `summer2024` (seeded as correct) |
| attempts to find it | 10/10 (dictionary exhausted in order) |
| elapsed | ~40ms |

zero lockout, zero backoff, sub-second full-dictionary exhaustion. this is
`basic_auth` behaving exactly as specified — it's an authentication
mechanism, not a rate limiter — but a dashboard or internal tool fronted by
nothing else (no `fail2ban`, no WAF, no rate-limit plugin in front of it)
inherits none of the brute-force resistance its operator may be assuming
it has.

takeaway: `basic_auth` on its own is a credential check, not a defense
against guessing. anything exposed with only `basic_auth` in front of it
needs either a strong, non-dictionary credential, or an explicit
rate-limiting layer in front of the auth check — ideally both. this is
directly relevant to this kit's own `control-dashboard` deployment, which
uses exactly this pattern.

## cross-cutting

same bug, five costumes: minting an identity, a request, a voucher, a
reputation clock, or a voucher *field* costs the attacker ~nothing to
reset or omit, so any defense keyed only on that unit's presence — with no
independent cost, delay, or explicit presence check that actually scales
with attack size — isn't a defense. bonds, ip-level limits, and
age-weighting each work in isolation because each adds an axis a sybil
can't reset for free — but #4 shows a well-intentioned axis (age) can
itself be reset cheaply if its clock starts at the wrong event, and #5
shows the cheapest reset of all: don't bother setting the field, and let
`undefined` fall through every check that assumed it would be there. #6 is
a different class of gap, not a reset: the windowed rate limiter works
exactly as configured, but "configured correctly" and "bounds total abuse"
are different claims once an attacker can see the threshold and simply
stay under it indefinitely. #7 is a third class again: not a free reset,
not a sizing gap, but a missing type check — `<` and `-` both silently
accept `NaN` in JavaScript, so a value that was never validated as "a
number" at all can sail through every comparison built to gate it. #8
stands apart from all of these: a confirmed negative, kept to document
that the one defense in this kit relying on JS's single-threaded event
loop rather than an explicit lock is a correct but silent invariant —
worth a standing regression test precisely because nothing announces it
as a security property when a future refactor breaks it. #9 steps outside
the protocol layer entirely: every other finding is about a check that
exists and has a gap; `basic_auth` alone has no check of this kind at
all, by design — a reminder that the perimeter in front of any of these
protocols needs its own, separate threat model.
