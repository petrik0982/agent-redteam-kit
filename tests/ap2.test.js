// exercises the real AP2 mock processor (naive + hardened) as a child
// process over real HTTP -- same code path the ap2_* attack scripts drive.
// own dedicated ports/file: this doesn't share the x402 servers' rate-limit
// or nonce-ledger state in tests/server.test.js.
const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { ethers } = require("ethers");
const { makeIntentMandate, honestHumanPresentBundle, honestDelegatedBundle } = require("../scripts/ap2_client");

const NAIVE_PORT = 4231;
const HARDENED_PORT = 4232;
const NAIVE_URL = `http://127.0.0.1:${NAIVE_PORT}/ap2/charge`;
const HARDENED_URL = `http://127.0.0.1:${HARDENED_PORT}/ap2/charge`;

let naiveProc;
let hardenedProc;

function spawnServer(port, hardened) {
  return spawn(process.execPath, [path.join(__dirname, "..", "server", "ap2_mock_processor.js")], {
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

async function post(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

before(async () => {
  naiveProc = spawnServer(NAIVE_PORT, false);
  hardenedProc = spawnServer(HARDENED_PORT, true);
  await Promise.all([waitUp(`http://127.0.0.1:${NAIVE_PORT}/_debug/balance/0x0`), waitUp(`http://127.0.0.1:${HARDENED_PORT}/_debug/balance/0x0`)]);
});

after(() => {
  naiveProc?.kill();
  hardenedProc?.kill();
});

// --- finding #10: mandate replay ---

test("hardened: a replayed cart+payment mandate bundle is charged once, not twice", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const first = await post(`${HARDENED_URL}/merchant-a`, bundle);
  const second = await post(`${HARDENED_URL}/merchant-a`, bundle);
  assert.equal(first.status, 200);
  assert.equal(second.status, 402);
  assert.equal(second.body.error, "payment_mandate_already_used");
});

test("naive: the same bundle replayed is charged twice (field-omission-class gap)", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const first = await post(`${NAIVE_URL}/merchant-a`, bundle);
  const second = await post(`${NAIVE_URL}/merchant-a`, bundle);
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
});

// --- finding #11: context redirect ---

test("hardened: a cart mandate authorized for merchant-a is rejected when submitted to merchant-b", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const result = await post(`${HARDENED_URL}/merchant-b`, bundle);
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "payee_mismatch");
});

test("naive: merchant-b gets paid from a cart the user only authorized for merchant-a", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 12, qty: 1 }] });
  const result = await post(`${NAIVE_URL}/merchant-b`, bundle);
  assert.equal(result.status, 200);
});

// --- finding #12: stale intent mandate ---

test("hardened: a cart generated against an already-expired intent mandate is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 100, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets", ttlMs: -5_000 });
  const bundle = await honestDelegatedBundle({ wallet, intentMandate, payeeId: "merchant-a", category: "event_tickets", items: [{ name: "ticket", unitPrice: 80, qty: 1 }] });
  const result = await post(`${HARDENED_URL}/merchant-a`, bundle);
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "intent_mandate_expired");
});

test("naive: a cart generated against an already-expired intent mandate is charged anyway", async () => {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 100, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets", ttlMs: -5_000 });
  const bundle = await honestDelegatedBundle({ wallet, intentMandate, payeeId: "merchant-a", category: "event_tickets", items: [{ name: "ticket", unitPrice: 80, qty: 1 }] });
  const result = await post(`${NAIVE_URL}/merchant-a`, bundle);
  assert.equal(result.status, 200);
});

// --- finding #13: scope creep (amount + category) ---

test("hardened: a cart exceeding the intent mandate's maxAmount is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 100, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets under $100" });
  const bundle = await honestDelegatedBundle({ wallet, intentMandate, payeeId: "merchant-a", category: "event_tickets", items: [{ name: "VIP ticket", unitPrice: 5000, qty: 1 }] });
  const result = await post(`${HARDENED_URL}/merchant-a`, bundle);
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "exceeds_intent_max_amount");
});

test("hardened: a cart outside the intent mandate's allowed categories is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 500, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets only" });
  const bundle = await honestDelegatedBundle({ wallet, intentMandate, payeeId: "merchant-a", category: "electronics", items: [{ name: "earbuds", unitPrice: 150, qty: 1 }] });
  const result = await post(`${HARDENED_URL}/merchant-a`, bundle);
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "category_not_authorized");
});

test("naive: a cart 50x over the intent mandate's maxAmount is charged anyway", async () => {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 100, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets under $100" });
  const bundle = await honestDelegatedBundle({ wallet, intentMandate, payeeId: "merchant-a", category: "event_tickets", items: [{ name: "VIP ticket", unitPrice: 5000, qty: 1 }] });
  const result = await post(`${NAIVE_URL}/merchant-a`, bundle);
  assert.equal(result.status, 200);
});

// --- finding #14: declared-vs-computed total ---

test("hardened: a chargeAmount that doesn't match the cart's own item total is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 10, qty: 1 }], chargeAmount: 500 });
  const result = await post(`${HARDENED_URL}/merchant-a`, bundle);
  assert.equal(result.status, 402);
  assert.equal(result.body.error, "charge_amount_does_not_match_items");
});

test("naive: a chargeAmount inflated far above the cart's own $10 item total is charged in full", async () => {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({ wallet, payeeId: "merchant-a", category: "books", items: [{ name: "novel", unitPrice: 10, qty: 1 }], chargeAmount: 500 });
  const result = await post(`${NAIVE_URL}/merchant-a`, bundle);
  assert.equal(result.status, 200);
  assert.equal(result.body.chargedAmount, 500);
});
