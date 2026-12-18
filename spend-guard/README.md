# Agent Spend Guard

> Lives in `spend-guard/` of the agent-redteam-kit repo. The kit attacks naive x402/ERC-8004 mocks; this is the defensive layer for the agent side.

**Stateful spend controls for AI agents that pay over [x402](https://github.com/coinbase/x402).**
Daily budgets, host and payee allow-lists, rate and loop limits, human approval, a kill switch and a tamper-evident audit log. It plugs into the official x402 client with one call.

```
$ npm run demo

Scenario                                             |  Bare x402 client  |  With Spend Guard
-----------------------------------------------------+--------------------+------------------
Fair purchase (1 call to /weather)                   |  $0.01             |  $0.01
Greedy server offers a $50 option first              |  $50               |  $0.05
Agent stuck in a loop (200 calls, same URL)          |  $2                |  $0.01
Price surge: 12 calls, price +$0.40 each time        |  $31.2             |  $0.4
Prompt-injected agent pays unknown address $0.90 x3  |  $2.7              |  $0
Server asks for a 24h signed authorization           |  $0.05             |  $0
-----------------------------------------------------+--------------------+------------------
TOTAL SPENT                                          |  $85.96            |  $0.47
```

The demo runs offline against a hostile mock server (real x402 v2 wire format, fake signatures): no wallet, no network, no money.

**Read the "Bare" column fairly:** the demo switches off the official SDK's own `$1` per-payment cap (`setSpendControls(false)`) to show what a stateless client does. With the SDK defaults, the `$50` and `$31` rows would be smaller; the loop, small-payment and unknown-payee rows would not.

## Verified on Base Sepolia

`docker compose run --rm live` runs a real x402 resource server (`@x402/express`, public testnet facilitator) and an agent using the official EVM scheme plus the guard. Last run, 2026-12-18:

```
PASS  1. cheap resource is paid and delivered
PASS  2. immediate identical repeat is blocked as a loop
PASS  3. same call after the window is allowed
PASS  4. $0.50 payment is held for approval and refused
PASS  5. 15 rapid calls do not become 15 payments  (0 paid)
PASS  6. on-chain spend equals what the guard recorded  (2000 vs 2000)
PASS  7. audit chain verifies
```

Settlements from three runs (first payment of each): [0xe07b…1268](https://sepolia.basescan.org/tx/0xe07b07996ac4ed75a59fcf00669f21cc07f9bb625dbf4ad3b7bd029f03011268), [0xc4f9…344e](https://sepolia.basescan.org/tx/0xc4f92b9fa9c967a89ea43e1a0966edad79275da9dcb648ab41fc8fe37382344e), [0x5f80…2ce1](https://sepolia.basescan.org/tx/0x5f80f32b7f48c1eaecea8fe9e9c9e293fa40b0f23b47155c20cfe1ab0c352ce1). In every run the agent's on-chain USDC balance dropped by exactly the amount in the guard's books.

## Why

The official x402 client ships with two controls: a per-payment USD cap (default `$1`) and an asset allow-list. That stops one huge payment. It does not stop a thousand small ones.

| Need | Official SDK | Spend Guard |
|---|---|---|
| Cap on one payment | yes | yes |
| Rolling 24h and lifetime budgets | no | yes |
| Payments per minute, duplicate/loop detection | no | yes |
| Host allow/block list, judged by the host that really asked for money (after redirects) | no | yes |
| Payee allow/block list, "ask me about new payees" | no | yes |
| Refuse long-lived signed authorizations | no | yes |
| Human approval above a threshold | no | yes |
| Kill switch (call, or `touch STOP`) | no | yes |
| Budget shared across processes (SQLite) | no | yes |
| Hash-chained audit log | no | yes |

Agents loop, get prompt-injected, and talk to servers that lie. Agent payment traffic is overwhelmingly tiny payments, so the dangerous failure is many small payments, not one large one.

## Quick start

```ts
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { SpendGuard, SqliteStore, usdc } from "agent-spend-guard";

const client = new x402Client().register("eip155:84532", new ExactEvmScheme(signer));

const guard = new SpendGuard({
  policy: {
    assets: [{
      network: "eip155:84532",
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", // USDC, Base Sepolia
      symbol: "USDC", decimals: 6,
      maxPerPayment: usdc("0.25"),
      dailyBudget: usdc("5"),
      approvalAbove: usdc("0.10"),
    }],
    allowedHosts: ["api.weather.example", "*.data.example"],
  },
  store: new SqliteStore("./data/spend.db"),
  auditPath: "./data/audit.jsonl",
  killSwitchFile: "./data/STOP",
  approver: async (q) => askHumanOnSlack(q), // returns true/false
});

guard.attach(client);                                                  // 1. hooks into the official client
const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client)); // 2. use this fetch for paid calls
const res = await pay("https://api.weather.example/forecast");
```

Both steps matter. `attach` enforces the rules; `guard.fetch` tells the guard which host *actually* answered with the 402, so a hostile server cannot name a trusted host inside its response. If you configure host rules and forget `guard.fetch`, payments are denied (`REQUEST_CONTEXT_MISSING`), not allowed.

Everything is denied unless the policy says otherwise: unknown asset, unknown network, no approver for an approval-gated payment, malformed amount, and so on.

## What it stops

| Attack or failure | Rule | Code |
|---|---|---|
| Server lists an expensive option first | non-compliant options are filtered out so the client can pick a fair one | (filtered) |
| Agent loop hammering one endpoint | duplicate window | `DUPLICATE` |
| Runaway agent spreads payments across URLs | per-minute cap | `RATE_LIMIT` |
| Many small payments add up | rolling 24h and lifetime budgets | `OVER_DAILY_BUDGET`, `OVER_TOTAL_BUDGET` |
| 20 parallel requests all pass the budget check | atomic reserve-then-sign (tested: 20 in parallel, budget for 5, exactly 5 paid) | `OVER_DAILY_BUDGET` |
| 402 body claims another host (`resource.url` spoofing) | request host vs claimed host | `RESOURCE_HOST_MISMATCH` |
| Allowed host redirects to another host | judged by the final host | `HOST_NOT_ALLOWED` |
| `https://trusted.com@evil.com`, `trusted.com.evil.com`, `evil-trusted.com` | real URL parsing, dot-boundary wildcard match | `HOST_NOT_ALLOWED` |
| Prompt-injected agent pays a new address | payee allow-list, block-list, or approve-new-payees | `PAYEE_NOT_ALLOWED`, `NEEDS_APPROVAL...` |
| Server asks for a signed authorization valid for a day | max validity (default 300 s) | `TIMEOUT_TOO_LONG` |
| Amounts like `1e6`, `-5`, `0x10`, `01`, `1.5` | strict integer parsing | `INVALID_AMOUNT` |
| Token swapped for a worthless/unknown one | asset allow-list | `ASSET_NOT_ALLOWED` |
| Paid, but no receipt came back | stays counted against the budget until the authorization expires | (audit: `payment_unconfirmed`) |
| Approver is down or slow | denied, not allowed | `APPROVAL_DENIED`, `APPROVAL_TIMEOUT` |
| Something is wrong, stop everything now | `guard.halt()` or create the kill-switch file | `HALTED` |
| Someone edits the log afterwards | SHA-256 hash chain, `AuditLog.verifyFile(path)` | n/a |

All of these are covered by tests (`npm test`, 87 tests).

## Policy reference

| Field | Meaning | Default |
|---|---|---|
| `assets[]` | allow-list: `network`, `asset`, `symbol`, `decimals`, `maxPerPayment`, `dailyBudget`, optional `totalBudget`, `approvalAbove` (atomic units; use `usdc("0.25")`) | required |
| `schemes` | allowed x402 schemes | `["exact"]` |
| `allowedHosts` / `blockedHosts` | exact host or `*.example.com` (subdomains only) | none |
| `allowedPayTo` / `blockedPayTo` | recipient addresses | none |
| `approveNewPayees` | ask a human on the first payment to each recipient | `false` |
| `requireHttps`, `allowInsecureLocalhost` | plain http only for localhost, and only if enabled | `true`, `false` |
| `requireResourceHostMatch` | deny if the 402 names a different host than the one requested | `true` |
| `maxTimeoutSeconds` | longest signed-authorization validity accepted | `300` |
| `maxPaymentsPerMinute` | across all hosts | `30` |
| `duplicateWindowSeconds` | identical payment (url, payee, amount, asset) inside this window is a loop; `0` disables | `3` |

Controls: `guard.halt(reason)`, `guard.resume()`, `guard.stats()`, `guard.audit`, `AuditLog.verifyFile(path)`.
The resolved policy is frozen: nothing the agent does at runtime can loosen it.

## Run it with Docker

```bash
docker compose run --rm demo          # the side-by-side demo above
docker compose run --rm test          # typecheck + all tests
docker compose up mock-server         # hostile mock x402 API on http://localhost:4020
docker build --target test .          # CI-style: build fails if any test fails
docker compose run --rm live          # real Base Sepolia check (needs .env with a funded TESTNET key)
```

`live` starts a real x402 resource server (`@x402/express` + the public testnet facilitator), runs an agent with the guard and the real EVM scheme against it, and compares the agent's on-chain USDC balance with the guard's books. Put `AGENT_PRIVATE_KEY=0x...` (a throwaway testnet key, funded at https://faucet.circle.com) into `.env`; the file is git-ignored.

Without Docker: Node 22.5+, `npm ci && npm test && npm run demo`.

## Honest limits (v0.1)

- **The guard runs in the agent's process.** It protects against bugs, loops, prompt injection and hostile servers. It does **not** protect against an attacker who already controls that process or the machine: they can read the signing key. For real money, keep the key in a separate signer that enforces the same limits and expose only signatures to the agent. This is the next planned component.
- **Not audited.** Treat as pre-1.0 security software. Review the code (about 800 lines in `src/`) before relying on it. Issues and reviews welcome.
- **x402 v2, "exact" scheme.** Tested end-to-end against a mock server speaking the real wire format using the official client. The `live` check above also runs it against the real EVM scheme and the public testnet facilitator on Base Sepolia. Not yet tested: mainnet, Solana, the `upto` scheme, and facilitators other than the public testnet one.
- **Budgets are in token units, not dollars.** There is no price oracle. Use stablecoins.
- **Uses `node:sqlite`**, which Node still marks experimental. The default `MemoryStore` has no such dependency.
- **A hash chain detects edits and deleted lines, not a truncated tail.** Ship entries off the box with `onAuditEvent` if that matters to you.
- A payment that was signed but whose outcome is unknown is counted as spent until its authorization expires. This is deliberately conservative and can briefly under-use the budget.

## License

MIT
