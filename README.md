# agent-redteam-kit

local mocks of an ERC-8004-shaped identity/reputation registry and an
x402-shaped per-request payment endpoint, each in a naive and a hardened
variant, plus three attack scripts that measure the difference. see
`docs/FINDINGS.md` for actual results.

scope: your own deployments, local or testnet, with your own authorization.
not a toolkit for mainnet contracts or production services you don't own.

```
contracts/
  IdentityRegistry.sol            ERC-721 identity registry, open mint
  ReputationRegistryNaive.sol     open feedback, no gate — vulnerable baseline
  ReputationRegistryGated.sol     bonded + age-weighted feedback — the fix
server/
  x402_mock_server.js             paid endpoint + inline facilitator, HARDENED=0|1
scripts/
  compile.js                      solc-js compile, no external binary fetch
  deploy.js                       deploys all three contracts
  wait_for_chain.js                polls RPC until it answers
  x402_client.js                   voucher build/sign helper
  publish_to_github.sh              init + gh repo create + push
  attacks/
    sybil_flood.js                 attack 1 — reputation flood
    rate_limit_probe.js            attack 2 — verify-cost flood
    payment_replay.js              attack 3 — voucher replay
docs/
  FINDINGS.md
  *_result.json                    raw output per attack
```

## run it — docker

```
docker compose build
docker compose up          # chain, deploy (one-shot), x402-naive, x402-hardened
```

`deploy` exits 0 once it's written `deployed.json` into the shared volume —
that's expected, it's a job, not a daemon. the other three stay up.

attacks run as a one-off against the running stack:

```
docker compose run --rm attacks npm run attack:sybil
docker compose run --rm attacks npm run attack:rate
docker compose run --rm attacks npm run attack:replay
```

reset state: `docker compose down -v && docker compose up --build`.

note: built and wired against the same scripts verified working outside
docker in this repo's history — the compose layer wasn't run against a live
docker daemon here (this environment's network policy blocks pulling
`node:22-slim` from docker hub). run `docker compose build && docker compose up`
on a machine with normal registry access and check the output against
`docs/FINDINGS.md` — if anything diverges, it's in the compose wiring, not the
underlying logic.

## run it — bare node (no docker)

four terminals.

```
# 1
npm install && node scripts/compile.js
npm run node

# 2
npm run deploy
HARDENED=0 PORT=4021 npm run server

# 3
HARDENED=1 PORT=4022 node server/x402_mock_server.js

# 4
npm run attack:sybil
npm run attack:rate
npm run attack:replay
```

tune with env: `N_SYBILS=100 npm run attack:sybil`, `CONCURRENCY=1000 npm run attack:rate`.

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

## extending

same pattern — naive route/contract, hardened counterpart, script that
attacks both:

- validation-registry bypass, once a public reference implementation ships
- voucher front-running (needs a real mempool — doesn't apply to the
  instant-mining local chain, does on a public testnet)
- resource/price substitution on a voucher's signed fields (this kit's mock
  already checks both; included as a regression test, see `verify()`)

## license

MIT.
