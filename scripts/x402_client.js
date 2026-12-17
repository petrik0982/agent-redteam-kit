// builds + signs an x402-shape payment voucher the way a legit client would.
// attack scripts reuse this and then misuse the result (replay it, etc).
const { ethers } = require("ethers");

function makeVoucher({ wallet, payTo, amount, resource, ttlMs = 60_000 }) {
  return {
    payer: wallet.address,
    payTo,
    amount,
    resource,
    nonce: ethers.hexlify(ethers.randomBytes(16)),
    expiresAt: Date.now() + ttlMs,
  };
}

const canonical = (v) =>
  JSON.stringify({ payer: v.payer, payTo: v.payTo, amount: v.amount, resource: v.resource, nonce: v.nonce, expiresAt: v.expiresAt });

const signVoucher = (wallet, voucher) => wallet.signMessage(canonical(voucher));

const toHeader = (voucher, signature) => Buffer.from(JSON.stringify({ voucher, signature })).toString("base64");

module.exports = { makeVoucher, signVoucher, toHeader, canonical };
