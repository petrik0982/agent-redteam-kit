// exercises the real ACP/UCP mock merchant (naive + hardened) as a child
// process over real HTTP. own dedicated ports/file, independent of the
// x402 and AP2 test suites' state.
const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { ethers } = require("ethers");
const { makeCredential, signCredential, makeWebhookEvent, signWebhook, canonicalRiskRequest } = require("../scripts/acp_ucp_client");

const NAIVE_PORT = 4251;
const HARDENED_PORT = 4252;
const NAIVE_URL = `http://127.0.0.1:${NAIVE_PORT}`;
const HARDENED_URL = `http://127.0.0.1:${HARDENED_PORT}`;

let naiveProc;
let hardenedProc;

function spawnServer(port, hardened) {
  return spawn(process.execPath, [path.join(__dirname, "..", "server", "acp_ucp_mock_merchant.js")], {
    env: { ...process.env, PORT: String(port), HARDENED: hardened ? "1" : "0" },
    stdio: "ignore",
  });
}

async function waitUp(debugUrl, timeoutMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(debugUrl);
      if (res.status === 200) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`server at ${debugUrl} did not come up in time`);
}

async function post(base, p, body, headers = {}) {
  const res = await fetch(`${base}${p}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}
async function get(base, p) {
  const res = await fetch(`${base}${p}`);
  return { status: res.status, body: await res.json() };
}

before(async () => {
  naiveProc = spawnServer(NAIVE_PORT, false);
  hardenedProc = spawnServer(HARDENED_PORT, true);
  await Promise.all([waitUp(`${NAIVE_URL}/_debug/balance/0x0`), waitUp(`${HARDENED_URL}/_debug/balance/0x0`)]);
});

after(() => {
  naiveProc?.kill();
  hardenedProc?.kill();
});

// --- finding #15: checkout-session idempotency ---

test("hardened: completing an already-completed checkout session returns the stored receipt, not a second charge", async () => {
  const wallet = ethers.Wallet.createRandom();
  const created = await post(HARDENED_URL, "/checkout-sessions", { lineItems: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const credential = makeCredential({ wallet, sessionId: created.body.id, amount: 12 });
  const signature = await signCredential(wallet, credential);
  const first = await post(HARDENED_URL, `/checkout-sessions/${created.body.id}/complete`, { credential, signature });
  const second = await post(HARDENED_URL, `/checkout-sessions/${created.body.id}/complete`, { credential, signature });
  assert.equal(first.body.payerRemainingBalance, second.body.payerRemainingBalance);
});

test("naive: completing an already-completed checkout session charges again", async () => {
  const wallet = ethers.Wallet.createRandom();
  const created = await post(NAIVE_URL, "/checkout-sessions", { lineItems: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const credential = makeCredential({ wallet, sessionId: created.body.id, amount: 12 });
  const signature = await signCredential(wallet, credential);
  const first = await post(NAIVE_URL, `/checkout-sessions/${created.body.id}/complete`, { credential, signature });
  const second = await post(NAIVE_URL, `/checkout-sessions/${created.body.id}/complete`, { credential, signature });
  assert.ok(second.body.payerRemainingBalance < first.body.payerRemainingBalance);
});

// --- finding #16: orphaned capability extension ---

const businessCapabilities = [{ name: "dev.ucp.shopping" }, { name: "dev.ucp.shopping.installments", extends: "dev.ucp.shopping" }];
const platformCapabilityNames = ["dev.ucp.shopping.installments"];

test("hardened: an extension whose base capability was never negotiated is removed", async () => {
  const result = await post(HARDENED_URL, "/ucp/negotiate", { businessCapabilities, platformCapabilityNames });
  const active = result.body.active.map((c) => c.name);
  assert.ok(!active.includes("dev.ucp.shopping.installments"));
});

test("naive: an extension whose base capability was never negotiated stays active", async () => {
  const result = await post(NAIVE_URL, "/ucp/negotiate", { businessCapabilities, platformCapabilityNames });
  const active = result.body.active.map((c) => c.name);
  assert.ok(active.includes("dev.ucp.shopping.installments"));
});

// --- finding #17: unsigned webhook forgery ---

test("hardened: an order-status webhook not signed by the business's own key is rejected", async () => {
  const attacker = ethers.Wallet.createRandom();
  const orderId = "order_test_1";
  const event = makeWebhookEvent({ orderId, status: "paid" });
  const forgedSignature = await signWebhook(attacker, event);
  const result = await post(HARDENED_URL, "/platform/webhooks/order-status", { event, signature: forgedSignature });
  assert.equal(result.status, 401);
  const check = await get(HARDENED_URL, `/_debug/order/${orderId}`);
  assert.equal(check.body.status, null);
});

test("naive: an order-status webhook not signed by the business's own key is still applied", async () => {
  const attacker = ethers.Wallet.createRandom();
  const orderId = "order_test_2";
  const event = makeWebhookEvent({ orderId, status: "paid" });
  const forgedSignature = await signWebhook(attacker, event);
  await post(NAIVE_URL, "/platform/webhooks/order-status", { event, signature: forgedSignature });
  const check = await get(NAIVE_URL, `/_debug/order/${orderId}`);
  assert.equal(check.body.status, "paid");
});

// --- finding #18: User-Signals header not covered by signature ---

test("hardened: swapping the User-Signals header after signing invalidates the signature", async () => {
  const wallet = ethers.Wallet.createRandom();
  const payload = { payerId: wallet.address, amount: 10 };
  const signedHeader = "ip-country=US;asn=15169";
  const signature = await wallet.signMessage(canonicalRiskRequest(payload, signedHeader, true));
  const result = await post(HARDENED_URL, "/acp/risk-signal-checkout", { payload, signature }, { "User-Signals": "ip-country=NG;asn=64512" });
  assert.equal(result.status, 402);
});

test("naive: swapping the User-Signals header after signing still verifies", async () => {
  const wallet = ethers.Wallet.createRandom();
  const payload = { payerId: wallet.address, amount: 10 };
  const signedHeader = "ip-country=US;asn=15169";
  const signature = await wallet.signMessage(canonicalRiskRequest(payload, signedHeader, false));
  const result = await post(NAIVE_URL, "/acp/risk-signal-checkout", { payload, signature }, { "User-Signals": "ip-country=NG;asn=64512" });
  assert.equal(result.status, 200);
});

// --- finding #19: cross-session credential reuse ---

test("hardened: a credential minted for one session cannot complete a different session", async () => {
  const wallet = ethers.Wallet.createRandom();
  const sessionA = await post(HARDENED_URL, "/checkout-sessions", { lineItems: [{ name: "paperback", unitPrice: 12, qty: 1 }] });
  const sessionB = await post(HARDENED_URL, "/checkout-sessions", { lineItems: [{ name: "espresso machine", unitPrice: 400, qty: 1 }] });
  const credential = makeCredential({ wallet, sessionId: sessionA.body.id, amount: 12 });
  const signature = await signCredential(wallet, credential);
  const result = await post(HARDENED_URL, `/checkout-sessions/${sessionB.body.id}/complete`, { credential, signature });
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "credential_not_bound_to_session");
});

test("naive: a credential minted for one session completes a different, unrelated session", async () => {
  const wallet = ethers.Wallet.createRandom();
  const sessionA = await post(NAIVE_URL, "/checkout-sessions", { lineItems: [{ name: "paperback", unitPrice: 12, qty: 1 }] });
  const sessionB = await post(NAIVE_URL, "/checkout-sessions", { lineItems: [{ name: "espresso machine", unitPrice: 400, qty: 1 }] });
  const credential = makeCredential({ wallet, sessionId: sessionA.body.id, amount: 12 });
  const signature = await signCredential(wallet, credential);
  const result = await post(NAIVE_URL, `/checkout-sessions/${sessionB.body.id}/complete`, { credential, signature });
  assert.equal(result.status, 200);
  assert.equal(result.body.chargedAmount, 12);
});
