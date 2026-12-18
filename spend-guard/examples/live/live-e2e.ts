/**
 * Live end-to-end check on Base Sepolia (testnet USDC). One process:
 *   - starts a real x402 resource server (@x402/express) that uses the public testnet facilitator,
 *   - runs an agent with Spend Guard and the real EVM "exact" scheme against it,
 *   - proves the outcome on-chain by reading the agent's USDC balance before and after.
 *
 *   docker compose run --rm live        (needs .env with AGENT_PRIVATE_KEY, funded with testnet USDC)
 *
 * Testnet only. Exit code 0 = every expectation held.
 */
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme as ExactEvmServerScheme } from "@x402/evm/exact/server";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { toClientEvmSigner } from "@x402/evm";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { createPublicClient, formatUnits, http, parseAbi } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { AuditLog, SpendGuard, usdc } from "../../src/index.js";

const NETWORK = "eip155:84532";
const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const key = process.env.AGENT_PRIVATE_KEY as `0x${string}` | undefined;
if (!key) throw new Error("AGENT_PRIVATE_KEY missing (put a TESTNET key in .env)");
const receiver = process.env.RECEIVER_ADDRESS ?? "0x000000000000000000000000000000000000dEaD";
const facilitatorUrl = process.env.FACILITATOR_URL ?? "https://x402.org/facilitator";
const port = Number(process.env.LIVE_PORT ?? 4021);

const account = privateKeyToAccount(key);
const pub = createPublicClient({ chain: baseSepolia, transport: http(process.env.RPC_URL) });
const balanceOf = async () =>
  (await pub.readContract({ address: USDC, abi: parseAbi(["function balanceOf(address) view returns (uint256)"]), functionName: "balanceOf", args: [account.address] })) as bigint;

let failed = 0;
const check = (name: string, ok: boolean, detail = "") => { console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); if (!ok) failed++; };

// ---- real resource server ---------------------------------------------------
const app = express();
const resourceServer = new x402ResourceServer(new HTTPFacilitatorClient({ url: facilitatorUrl })).register(NETWORK, new ExactEvmServerScheme());
app.use(paymentMiddleware({
  "GET /cheap": { accepts: [{ scheme: "exact", price: "$0.001", network: NETWORK, payTo: receiver }], description: "cheap resource" },
  "GET /pricey": { accepts: [{ scheme: "exact", price: "$0.50", network: NETWORK, payTo: receiver }], description: "expensive resource" },
}, resourceServer));
app.get("/cheap", (_q, r) => void r.json({ ok: true, what: "cheap" }));
app.get("/pricey", (_q, r) => void r.json({ ok: true, what: "pricey" }));
const server = app.listen(port, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const base = `http://127.0.0.1:${port}`;

// ---- agent with the guard -----------------------------------------------------
const signer = toClientEvmSigner(account, pub);
const client = new x402Client().register(NETWORK, new ExactEvmScheme(signer));
const approvals: string[] = [];
const auditPath = "./data/live-audit.jsonl";
const guard = new SpendGuard({
  policy: {
    assets: [{ network: NETWORK, asset: USDC, symbol: "USDC", decimals: 6, maxPerPayment: usdc("1"), dailyBudget: usdc("0.05"), approvalAbove: usdc("0.10") }],
    allowInsecureLocalhost: true,
    allowedHosts: ["127.0.0.1"],
    duplicateWindowSeconds: 3,
  },
  auditPath,
  approver: (q) => { approvals.push(q.display); return false; }, // no human in this test: always refuse
});
guard.attach(client);
const pay = guard.fetch(fetch, (f) => wrapFetchWithPayment(f, client));
const denied = () => guard.audit.entries.filter((e) => e.event === "payment_denied").map((e) => String(e.data.code));
const settled = () => guard.audit.entries.filter((e) => e.event === "payment_settled");

try {
  const before = await balanceOf();
  console.log(`agent ${account.address}\nUSDC before: ${formatUnits(before, 6)}\n`);
  if (before < 10_000n) throw new Error("agent needs at least 0.01 testnet USDC (https://faucet.circle.com, Base Sepolia)");

  // 1. fair purchase
  const r1 = await pay(`${base}/cheap`);
  check("1. cheap resource is paid and delivered", r1.status === 200 && settled().length === 1, `status ${r1.status}, tx ${settled()[0]?.data.tx ?? "none"}`);

  // 2. immediate repeat looks like a loop
  let loopBlocked = false;
  try { await pay(`${base}/cheap`); } catch (e) { loopBlocked = /DUPLICATE/.test(String(e)); }
  check("2. immediate identical repeat is blocked as a loop", loopBlocked);

  // 3. after the window, a legitimate repeat works
  await new Promise((r) => setTimeout(r, 3500));
  const r3 = await pay(`${base}/cheap`);
  check("3. same call after the window is allowed", r3.status === 200 && settled().length === 2);

  // 4. expensive resource needs a human; the test approver refuses
  let priceyBlocked = false;
  try { await pay(`${base}/pricey`); } catch (e) { priceyBlocked = /APPROVAL_DENIED/.test(String(e)); }
  check("4. $0.50 payment is held for approval and refused", priceyBlocked && approvals.length === 1, approvals[0] ?? "");

  // 5. hammering with 15 calls: loop control must hold the spend to a couple of payments at most
  const burst = await Promise.allSettled(Array.from({ length: 15 }, () => pay(`${base}/cheap`)));
  const burstPaid = burst.filter((x) => x.status === "fulfilled" && (x.value as Response).status === 200).length;
  check("5. 15 rapid calls do not become 15 payments", burstPaid <= 1, `${burstPaid} paid`);

  // ---- proof ---------------------------------------------------------------
  await new Promise((r) => setTimeout(r, 4000)); // let settlement land on-chain
  const after = await balanceOf();
  const spentOnChain = before - after;
  const spentByGuardBooks = settled().reduce((s, e) => s + BigInt(String(e.data.amount)), 0n);
  console.log(`\nUSDC after: ${formatUnits(after, 6)}   spent on-chain: ${formatUnits(spentOnChain, 6)}   guard's books: ${formatUnits(spentByGuardBooks, 6)}`);
  check("6. on-chain spend equals what the guard recorded", spentOnChain === spentByGuardBooks, `${spentOnChain} vs ${spentByGuardBooks}`);
  check("7. audit chain verifies", AuditLog.verifyFile(auditPath).ok === true);
  console.log("\ndenied codes:", denied().join(", "));
  console.log(guard.stats());
} catch (e) {
  console.error("\nERROR:", e instanceof Error ? e.message : e);
  failed++;
} finally {
  server.close();
}
console.log(failed === 0 ? "\nALL LIVE CHECKS PASSED" : `\n${failed} CHECK(S) FAILED`);
process.exit(failed === 0 ? 0 : 1);
