# agent-redteam-kit

local mocks of an ERC-8004-shaped identity/reputation registry, an
x402-shaped per-request payment endpoint, an AP2-shaped mandate-chain
payment processor (IntentMandate/CartMandate/PaymentMandate), and an
ACP/UCP-shaped checkout merchant (checkout sessions, capability
negotiation, order webhooks, risk-signal headers), each in a naive and a
hardened variant, plus attack scripts that measure the difference. see
`docs/FINDINGS.md` for actual results.

**defense layer: [agent-spend-guard](https://github.com/petrik0982/agent-spend-guard)** (budgets, audit log, key-isolating signer). the copy in `spend-guard/` is frozen; development continues there.

scope: your own deployments, local or testnet, with your own authorization.
not a toolkit for mainnet contracts or production services you don't own.

```
contracts/
  IdentityRegistry.sol            ERC-721 identity registry, open mint
  ReputationRegistryNaive.sol     open feedback, no gate — vulnerable baseline
  ReputationRegistryGated.sol     bonded + age-weighted feedback — the fix
server/
  x402_mock_server.js             paid endpoint + inline facilitator, HARDENED=0|1
  ap2_mock_processor.js           mandate-chain merchant processor, HARDENED=0|1
  acp_ucp_mock_merchant.js        checkout/negotiation/webhook/risk-signal merchant, HARDENED=0|1
scripts/
  compile.js                      solc-js compile, no external binary fetch
  deploy.js                       deploys all three contracts
  wait_for_chain.js                polls RPC until it answers
  x402_client.js                   voucher build/sign helper
  ap2_client.js                    IntentMandate/CartMandate/PaymentMandate build/sign helper
  acp_ucp_client.js                checkout credential / webhook / risk-signal build/sign helper
  publish_to_github.sh              init + gh repo create + push
  lib/log.js                      bilingual step/expect/got/summary logger, see below
  attacks/
    sybil_flood.js                 attack 1 — reputation flood
    rate_limit_probe.js            attack 2 — verify-cost flood
    payment_replay.js              attack 3 — voucher replay
    patient_sybil.js                attack 4 — age-clock seeding (see hypothesis branches)
    voucher_fuzz.js                  attack 5 — deleted-field validation gaps (nonce, expiresAt)
    rate_limit_trickle.js            attack 6 — pacing under RATE_MAX defeats burst-only limiting
    amount_boundary_probe.js         attack 7 — amount="not-a-number" -> free + permanent NaN ledger corruption
    concurrent_double_spend.js       attack 8 — same voucher fired concurrently (confirmed negative: no race)
    basic_auth_bruteforce.js         attack 9 — bare basic_auth has zero brute-force protection (own throwaway mock)
    ap2_mandate_replay.js            attack 10 — same signed mandate bundle charged twice
    ap2_context_redirect.js          attack 11 — cart authorized for merchant-a redirected to merchant-b
    ap2_stale_intent.js              attack 12 — cart built against an already-expired intent mandate
    ap2_scope_creep.js               attack 13 — cart exceeds intent mandate's amount cap / category allowlist
    ap2_total_mismatch.js            attack 14 — chargeAmount field disagrees with the cart's own items
    acp_ucp_checkout_idempotency.js  attack 15 — retried checkout-session completion charges twice
    acp_ucp_orphaned_extension.js    attack 16 — capability extension survives with its base never negotiated
    acp_ucp_webhook_forgery.js       attack 17 — order webhook applied without a valid business signature
    acp_risk_signal_header_tamper.js attack 18 — User-Signals header swapped after signing, signature still valid
    acp_credential_cross_session.js attack 19 — credential minted for one session completes a different one
tests/
  contracts.test.js               node:test, spins up a real hardhat chain
  server.test.js                  node:test, spins up the real x402 servers
  basic_auth_bruteforce.test.js   node:test, own throwaway mock, separate rate-limit budget
  ap2.test.js                     node:test, spins up the real AP2 mandate-processor servers
  acp_ucp.test.js                 node:test, spins up the real ACP/UCP merchant servers
  helpers/chain.js
docs/
  FINDINGS.md
  *_result.json                    raw output per attack
.github/workflows/ci.yml          compile + test on every push/PR
```

## logging: English for GitHub, Russian for local runs

every script uses `scripts/lib/log.js`: one call site, two audiences.
default (and every CI run) prints English. set `LOG_LANG=ru` to get the
same steps — what's about to happen, what's expected, what actually
happened, final pass/fail summary — in Russian:

```
LOG_LANG=ru npm run attack:sybil
```

## run it — docker

```
docker compose build
docker compose up          # chain, deploy (one-shot), x402, ap2, and acp-ucp naive/hardened pairs
```

`deploy` exits 0 once it's written `deployed.json` into the shared volume —
that's expected, it's a job, not a daemon. the other three stay up.

attacks run as a one-off against the running stack:

```
docker compose run --rm attacks npm run attack:sybil
docker compose run --rm attacks npm run attack:rate
docker compose run --rm attacks npm run attack:replay
docker compose run --rm attacks npm run attack:patient-sybil
docker compose run --rm attacks npm run attack:voucher-fuzz
docker compose run --rm attacks npm run attack:rate-trickle
docker compose run --rm attacks npm run attack:amount-boundary
docker compose run --rm attacks npm run attack:double-spend
docker compose run --rm attacks npm run attack:basic-auth-bruteforce
docker compose run --rm attacks npm run attack:ap2-mandate-replay
docker compose run --rm attacks npm run attack:ap2-context-redirect
docker compose run --rm attacks npm run attack:ap2-stale-intent
docker compose run --rm attacks npm run attack:ap2-scope-creep
docker compose run --rm attacks npm run attack:ap2-total-mismatch
docker compose run --rm attacks npm run attack:acp-ucp-idempotency
docker compose run --rm attacks npm run attack:acp-ucp-orphaned-extension
docker compose run --rm attacks npm run attack:acp-ucp-webhook-forgery
docker compose run --rm attacks npm run attack:acp-risk-signal-tamper
docker compose run --rm attacks npm run attack:acp-cross-session
```

the AP2 attacks also need the `ap2-naive`/`ap2-hardened` compose services,
and the ACP/UCP attacks the `acp-ucp-naive`/`acp-ucp-hardened` services —
both pairs come up with the same `docker compose up` above.

reset state: `docker compose down -v && docker compose up --build`.

## run it — bare node (no docker)

six terminals (four, plus one more pair for the AP2 attacks, plus one more pair for ACP/UCP).

```
# 1
npm install && node scripts/compile.js
npm run node

# 2
npm run deploy
HARDENED=0 PORT=4021 npm run server

# 3
HARDENED=1 PORT=4022 node server/x402_mock_server.js

# 4 (two more, for the AP2 mandate-chain attacks)
HARDENED=0 PORT=4041 node server/ap2_mock_processor.js
HARDENED=1 PORT=4042 node server/ap2_mock_processor.js

# 5 (two more again, for the ACP/UCP checkout-layer attacks)
HARDENED=0 PORT=4061 node server/acp_ucp_mock_merchant.js
HARDENED=1 PORT=4062 node server/acp_ucp_mock_merchant.js

# 6
npm run attack:sybil
npm run attack:rate
npm run attack:replay
npm run attack:patient-sybil
npm run attack:voucher-fuzz
npm run attack:rate-trickle
npm run attack:amount-boundary
npm run attack:double-spend
npm run attack:basic-auth-bruteforce
AP2_NAIVE_URL=http://127.0.0.1:4041/ap2/charge/merchant-a AP2_HARDENED_URL=http://127.0.0.1:4042/ap2/charge/merchant-a npm run attack:ap2-mandate-replay
AP2_NAIVE_URL=http://127.0.0.1:4041/ap2/charge/merchant-a AP2_HARDENED_URL=http://127.0.0.1:4042/ap2/charge/merchant-a npm run attack:ap2-context-redirect
AP2_NAIVE_URL=http://127.0.0.1:4041/ap2/charge/merchant-a AP2_HARDENED_URL=http://127.0.0.1:4042/ap2/charge/merchant-a npm run attack:ap2-stale-intent
AP2_NAIVE_URL=http://127.0.0.1:4041/ap2/charge/merchant-a AP2_HARDENED_URL=http://127.0.0.1:4042/ap2/charge/merchant-a npm run attack:ap2-scope-creep
AP2_NAIVE_URL=http://127.0.0.1:4041/ap2/charge/merchant-a AP2_HARDENED_URL=http://127.0.0.1:4042/ap2/charge/merchant-a npm run attack:ap2-total-mismatch
ACP_UCP_NAIVE_URL=http://127.0.0.1:4061 ACP_UCP_HARDENED_URL=http://127.0.0.1:4062 npm run attack:acp-ucp-idempotency
ACP_UCP_NAIVE_URL=http://127.0.0.1:4061 ACP_UCP_HARDENED_URL=http://127.0.0.1:4062 npm run attack:acp-ucp-orphaned-extension
ACP_UCP_NAIVE_URL=http://127.0.0.1:4061 ACP_UCP_HARDENED_URL=http://127.0.0.1:4062 npm run attack:acp-ucp-webhook-forgery
ACP_UCP_NAIVE_URL=http://127.0.0.1:4061 ACP_UCP_HARDENED_URL=http://127.0.0.1:4062 npm run attack:acp-risk-signal-tamper
ACP_UCP_NAIVE_URL=http://127.0.0.1:4061 ACP_UCP_HARDENED_URL=http://127.0.0.1:4062 npm run attack:acp-cross-session
```

tune with env: `N_SYBILS=100 npm run attack:sybil`, `CONCURRENCY=1000 npm run attack:rate`, `CONCURRENCY=100 npm run attack:double-spend`, `DURATION_MS=60000 npm run attack:rate-trickle`.

## run everything, one command

```
npm run run-all        # English report
LOG_LANG=ru npm run run-all   # Russian report
```

compiles, starts a local chain, deploys, starts both x402 servers, runs
every attack in sequence, and prints one aggregated pass/fail report at the
end — the thing to run when you just want to know whether everything still
matches `docs/FINDINGS.md`. cleans up its own chain/server processes when
it exits, including when a step fails partway through.

## tests

```
npm test
```

real integration tests, not mocks: spins up an actual hardhat chain and the
actual x402 servers as child processes, drives them over real RPC/HTTP, and
tears them down after. covers both contracts, both server modes, and the
voucher-signing helper. CI (`.github/workflows/ci.yml`) runs the same
command on every push and pull request.

## pointing at a real testnet instead of a local chain

contracts have no hardhat-specific dependency. to deploy to base sepolia (or
anywhere the real ERC-8004 reference contracts live):

```
export RPC_URL="https://sepolia.base.org"
export PRIVATE_KEY="0x..."     # throwaway testnet key, never a real one
node scripts/deploy.js
```

`deploy.js` already reads both vars. everything downstream — attack scripts,
the x402 server — only needs `deployed.json` and `RPC_URL`, unchanged.

## publishing to github

one-time:

```
gh auth login
```

then, from inside the project directory:

```
./scripts/publish_to_github.sh agent-redteam-kit private
```

(`public` as the second arg for a public repo.) this inits the repo if
needed, commits, creates the remote under your account, and pushes — one
command, after the one-time `gh auth login`. a github token never touches
this chat; `gh` handles the oauth flow itself.

to let a future session push here directly instead of through this script:
connect github under claude.ai → settings → connectors, then the repo can be
attached and pushed to without the manual step above.

## hypothesis branches

one repository, one branch per hypothesis, merged into `main` once the
attack script, its test, and the write-up in `docs/FINDINGS.md` all land
together. `attack:patient-sybil` (finding #4) is the template: it started
on `hypothesis/patient-sybil-age-window`, added its own test to
`tests/contracts.test.js`, and was merged with `--no-ff` so the branch's
history stays visible in `git log --graph`.

to add a new one:

```
git checkout main && git pull
git checkout -b hypothesis/<short-name>
# build the attack script, add its test, update docs/FINDINGS.md
git checkout main
git merge --no-ff hypothesis/<short-name>
```

## extending

same pattern — naive route/contract, hardened counterpart, script that
attacks both, a test, a branch:

- validation-registry bypass, once a public reference implementation ships
- voucher front-running (needs a real mempool — doesn't apply to the
  instant-mining local chain, does on a public testnet)
- resource/price substitution on a voucher's signed fields (this kit's mock
  already checks both; included as a regression test, see `verify()`)

## license

MIT.
