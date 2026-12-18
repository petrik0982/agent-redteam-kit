// exercises the real x402 mock server (naive + hardened) as a child
// process over real HTTP — same code path the attack scripts drive.
const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { ethers } = require("ethers");
const { makeVoucher, signVoucher, toHeader, canonical } = require("../scripts/x402_client");

const NAIVE_PORT = 4121;
const HARDENED_PORT = 4122;
const NAIVE_URL = `http://127.0.0.1:${NAIVE_PORT}/premium-data`;
const HARDENED_URL = `http://127.0.0.1:${HARDENED_PORT}/premium-data`;

let naiveProc;
let hardenedProc;

function spawnServer(port, hardened) {
  return spawn(process.execPath, [path.join(__dirname, "..", "server", "x402_mock_server.js")], {
    env: { ...process.env, PORT: String(port), HARDENED: hardened ? "1" : "0" },
    stdio: "ignore",
  });
}

async function waitUp(url, timeoutMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.status === 402 || res.status === 200) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`server at ${url} did not come up in time`);
}

async function signedHeaderFor(url) {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
  const signature = await signVoucher(wallet, voucher);
  return { header: toHeader(voucher, signature), voucher, wallet };
}

before(async () => {
  naiveProc = spawnServer(NAIVE_PORT, false);
  hardenedProc = spawnServer(HARDENED_PORT, true);
  await Promise.all([waitUp(NAIVE_URL), waitUp(HARDENED_URL)]);
});

after(() => {
  naiveProc.kill();
  hardenedProc.kill();
});

test("no X-PAYMENT header returns 402 with price terms", async () => {
  const res = await fetch(NAIVE_URL);
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.ok(Array.isArray(body.accepts) && body.accepts.length > 0);
});

test("a correctly signed, first-use voucher is served with 200 on both server modes", async () => {
  for (const url of [NAIVE_URL, HARDENED_URL]) {
    const { header } = await signedHeaderFor(url);
    const res = await fetch(url, { headers: { "X-PAYMENT": header } });
    assert.equal(res.status, 200, `expected 200 from ${url}`);
    const body = await res.json();
    assert.ok(typeof body.payerRemainingBalance === "number");
  }
});

test("a tampered signature is rejected with reason bad_signature or signature_does_not_match_payer", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
  const realSignature = await signVoucher(wallet, voucher);
  const tampered = realSignature.slice(0, -4) + "dead"; // flip the tail, still right shape
  const header = toHeader(voucher, tampered);

  const res = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.ok(["bad_signature", "signature_does_not_match_payer"].includes(body.reason), body.reason);
});

test("naive server: the same voucher replays successfully", async () => {
  const { header } = await signedHeaderFor(NAIVE_URL);
  const first = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  const second = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(first.status, 200);
  assert.equal(second.status, 200); // the vulnerability this kit exists to demonstrate
});

test("hardened server: the same voucher is rejected on replay with nonce_already_used", async () => {
  const { header } = await signedHeaderFor(HARDENED_URL);
  const first = await fetch(HARDENED_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(first.status, 200);

  const second = await fetch(HARDENED_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(second.status, 402);
  const body = await second.json();
  assert.equal(body.reason, "nonce_already_used");
});

test("resource binding: a voucher signed for a different resource is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/some-other-endpoint" });
  const header = toHeader(voucher, await signVoucher(wallet, voucher));

  const res = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.reason, "resource_mismatch");
});

test("underpriced voucher is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.001, resource: "/premium-data" });
  const header = toHeader(voucher, await signVoucher(wallet, voucher));

  const res = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.reason, "insufficient_amount");
});

test("expired voucher is rejected", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({
    wallet,
    payTo: "0xFACADE0000000000000000000000000000FACAD",
    amount: 0.01,
    resource: "/premium-data",
    ttlMs: -1000, // already expired
  });
  const header = toHeader(voucher, await signVoucher(wallet, voucher));

  const res = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.reason, "expired");
});

test("a voucher with the nonce field deleted before signing is still accepted (field-omission gap)", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
  delete voucher.nonce; // canonical() drops the key when it reads back as undefined
  const signature = await wallet.signMessage(canonical(voucher));
  const header = toHeader(voucher, signature);

  for (const url of [NAIVE_URL, HARDENED_URL]) {
    const res = await fetch(url, { headers: { "X-PAYMENT": header } });
    assert.equal(res.status, 200, `expected the no-nonce voucher to be accepted by ${url} (documenting the gap)`);
  }
});

test("a voucher with the expiresAt field deleted never expires, even if it logically should have", async () => {
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({
    wallet,
    payTo: "0xFACADE0000000000000000000000000000FACAD",
    amount: 0.01,
    resource: "/premium-data",
    ttlMs: -999_999_999, // already expired many times over, if the field survived
  });
  delete voucher.expiresAt;
  const signature = await wallet.signMessage(canonical(voucher));
  const header = toHeader(voucher, signature);

  const res = await fetch(NAIVE_URL, { headers: { "X-PAYMENT": header } });
  assert.equal(res.status, 200, "expected the no-expiresAt voucher to bypass the expiry check (documenting the gap)");
});

test("a voucher with amount='not-a-number' is accepted for free and permanently corrupts the payer's ledger balance to NaN", async () => {
  // NaN compares false against everything: `NaN < PRICE` doesn't reject,
  // `balanceOf(payer) < NaN` doesn't reject either. settle() then computes
  // `balanceOf(payer) - NaN`, parking the account at NaN forever. JSON
  // encodes that NaN as the literal null, so the debug endpoint reads back
  // `balance: null`, not `NaN` -- check for null, not Number.isNaN().
  for (const url of [NAIVE_URL, HARDENED_URL]) {
    const wallet = ethers.Wallet.createRandom();
    const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: "not-a-number", resource: "/premium-data" });
    const header = toHeader(voucher, await signVoucher(wallet, voucher));

    const res = await fetch(url, { headers: { "X-PAYMENT": header } });
    assert.equal(res.status, 200, `expected the NaN-amount voucher to be served for free by ${url} (documenting the gap)`);

    const balRes = await fetch(url.replace("/premium-data", `/_debug/balance/${wallet.address}`));
    const bal = (await balRes.json()).balance;
    assert.equal(bal, null, `expected the payer's balance to be corrupted to NaN (reads back as null) on ${url}, got ${bal}`);

    // the corruption is permanent, not a one-off: a second, perfectly
    // well-formed voucher from the same wallet is still served for free.
    const wallet2Voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 500, resource: "/premium-data" });
    const header2 = toHeader(wallet2Voucher, await signVoucher(wallet, wallet2Voucher));
    const res2 = await fetch(url, { headers: { "X-PAYMENT": header2 } });
    assert.equal(res2.status, 200, `expected a normal follow-up voucher from the corrupted wallet to still be served for free by ${url}`);
  }
});

test("hardened server: firing the same voucher N times concurrently (not sequentially) still lets exactly one through", async () => {
  // payment_replay.js (finding #3) replays sequentially -- await, then await
  // again -- which only proves the nonce is checked *eventually*. this fires
  // every request before awaiting any of them, to rule out a check-then-set
  // race in verify()/settle() under genuine concurrent dispatch. node's
  // single-threaded event loop with no `await` between the check and the
  // `usedNonces.add()` write makes this safe by construction, but
  // "safe by construction" is exactly the kind of claim worth a test that
  // fails if it's ever not true anymore (e.g. an await gets introduced
  // between the two during a refactor).
  //
  // kept smaller than attack:double-spend's own default (20, or 100 for the
  // documented live run): this test shares one hardened server process (and
  // its IP rate-limit counter) with every other test in this file.
  const CONCURRENCY = 5;
  const wallet = ethers.Wallet.createRandom();
  const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
  const header = toHeader(voucher, await signVoucher(wallet, voucher));

  const inFlight = Array.from({ length: CONCURRENCY }, () => fetch(HARDENED_URL, { headers: { "X-PAYMENT": header } }));
  const statuses = (await Promise.all(inFlight)).map((r) => r.status);
  const succeeded = statuses.filter((s) => s === 200).length;
  assert.equal(succeeded, 1, `expected exactly 1 success among ${CONCURRENCY} concurrent replays, got ${succeeded}: ${statuses.join(",")}`);
});

test("hardened server: staying at or under RATE_MAX requests in one window produces zero 429s", async () => {
  // operationalizes the trickle-evasion finding without a real-time wait:
  // the windowed counter's only job is counting, not detecting pacing, so
  // RATE_MAX requests sent quickly (well inside RATE_WINDOW_MS) must all
  // clear -- the same server state a slow trickle would also leave intact,
  // just reached in milliseconds instead of a paced run over real time.
  //
  // kept deliberately small (well under RATE_MAX=20), not just "under the
  // limit": this test shares one real server process (and its IP counter)
  // with every other test in this file, several of which already send a
  // handful of hardened requests of their own before this one runs -- this
  // only needs to demonstrate the boundary, not spend the whole budget.
  const UNDER_LIMIT = 5;
  const requests = Array.from({ length: UNDER_LIMIT }, async () => {
    const { header } = await signedHeaderFor(HARDENED_URL);
    return fetch(HARDENED_URL, { headers: { "X-PAYMENT": header } }).then((r) => r.status);
  });
  const statuses = await Promise.all(requests);
  assert.ok(!statuses.includes(429), `expected no 429s among ${UNDER_LIMIT} requests under RATE_MAX, got: ${statuses.join(",")}`);
  assert.ok(statuses.every((s) => s === 200), `expected all 200s, got: ${statuses.join(",")}`);
});
test("hardened server: IP rate limit trips after RATE_MAX garbage requests", async () => {
  const requests = Array.from({ length: 25 }, async () => {
    const w = ethers.Wallet.createRandom();
    const voucher = makeVoucher({ wallet: w, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
    const header = toHeader(voucher, "0x" + "11".repeat(65)); // garbage signature, right shape
    return fetch(HARDENED_URL, { headers: { "X-PAYMENT": header } }).then((r) => r.status);
  });
  const statuses = await Promise.all(requests);
  assert.ok(statuses.includes(429), `expected at least one 429 among: ${statuses.join(",")}`);
});

test("canonical() is order-stable regardless of key insertion order in the source voucher", () => {
  const a = { payer: "0x1", payTo: "0x2", amount: 1, resource: "/r", nonce: "n", expiresAt: 1 };
  const b = { expiresAt: 1, nonce: "n", resource: "/r", amount: 1, payTo: "0x2", payer: "0x1" };
  assert.equal(canonical(a), canonical(b));
});
