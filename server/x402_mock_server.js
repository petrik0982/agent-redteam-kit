// minimal x402-shape paid endpoint + inline facilitator. not the real
// coinbase x402 wire format — reimplements the same primitive (402 + signed
// voucher on retry) to probe the failure modes that matter: replay, resource
// binding, and cost asymmetry between sender and verifier.
//
// HARDENED=1 turns on: nonce ledger (no replay), ip-keyed rate limit ahead of
// signature recovery, payer-keyed rate limit behind it.
const express = require("express");
const { ethers } = require("ethers");

const PORT = process.env.PORT || 4021;
const HARDENED = process.env.HARDENED === "1";
const PRICE = 0.01;
const PAY_TO = "0x000000000000000000000000000000000000FACADE".slice(0, 42);
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 20;

const balances = new Map();
const usedNonces = new Set();
const hits = new Map();

const balanceOf = (addr) => {
  if (!balances.has(addr)) balances.set(addr, 1000);
  return balances.get(addr);
};

const canonical = (v) =>
  JSON.stringify({ payer: v.payer, payTo: v.payTo, amount: v.amount, resource: v.resource, nonce: v.nonce, expiresAt: v.expiresAt });

function verify(voucher, signature, resourcePath) {
  let recovered;
  try {
    recovered = ethers.verifyMessage(canonical(voucher), signature);
  } catch {
    return { ok: false, reason: "bad_signature" };
  }
  if (recovered.toLowerCase() !== voucher.payer.toLowerCase()) return { ok: false, reason: "signature_does_not_match_payer" };
  if (voucher.resource !== resourcePath) return { ok: false, reason: "resource_mismatch" };
  if (voucher.amount < PRICE) return { ok: false, reason: "insufficient_amount" };
  if (Date.now() > voucher.expiresAt) return { ok: false, reason: "expired" };
  if (HARDENED && usedNonces.has(voucher.nonce)) return { ok: false, reason: "nonce_already_used" };
  if (balanceOf(voucher.payer) < voucher.amount) return { ok: false, reason: "insufficient_balance" };
  return { ok: true };
}

function settle(voucher) {
  balances.set(voucher.payer, balanceOf(voucher.payer) - voucher.amount);
  if (HARDENED) usedNonces.add(voucher.nonce);
}

function rateLimited(key) {
  if (!HARDENED) return false;
  const now = Date.now();
  const log = (hits.get(key) || []).filter((t) => now - t < RATE_WINDOW_MS);
  log.push(now);
  hits.set(key, log);
  return log.length > RATE_MAX;
}

const app = express();
app.use(express.json());

app.get("/premium-data", (req, res) => {
  const header = req.header("X-PAYMENT");

  if (!header) {
    return res.status(402).json({
      error: "payment required",
      accepts: [{ scheme: "exact", price: PRICE, payTo: PAY_TO, resource: "/premium-data", asset: "mock-usdc" }],
    });
  }

  // ip check before touching the payload — cheap rejection ahead of expensive
  // signature recovery.
  if (rateLimited("ip:" + req.ip)) {
    return res.status(429).json({ error: "rate limited (ip)", retryAfterMs: RATE_WINDOW_MS });
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
  } catch {
    return res.status(400).json({ error: "malformed X-PAYMENT header" });
  }
  const { voucher, signature } = payload;

  if (rateLimited("payer:" + voucher?.payer)) {
    return res.status(429).json({ error: "rate limited (payer)", retryAfterMs: RATE_WINDOW_MS });
  }

  const result = verify(voucher, signature, "/premium-data");
  if (!result.ok) {
    return res.status(402).json({ error: "payment invalid", reason: result.reason });
  }

  settle(voucher);
  res.status(200).json({
    data: "premium on-chain metric, computed fresh",
    servedAt: Date.now(),
    payerRemainingBalance: balanceOf(voucher.payer),
  });
});

app.get("/_debug/balance/:addr", (req, res) => res.json({ address: req.params.addr, balance: balanceOf(req.params.addr) }));

app.listen(PORT, "0.0.0.0", () => console.log(`x402 mock (${HARDENED ? "hardened" : "naive"}) on :${PORT}`));
