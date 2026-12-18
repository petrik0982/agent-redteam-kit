// builds + signs ACP/UCP-shape objects the way a legit platform, merchant,
// or payer would: a UCP checkout-session completion credential, a UCP
// order-status webhook event, and an ACP-style signed checkout request
// carrying a risk-signal header. attack scripts reuse these and then
// misuse the result.
//
// NOT the real ACP/UCP wire format (OpenAPI + JSON-LD capability objects,
// JWS-signed webhooks with JWK signing_keys) -- reimplements the same
// primitives with a single EOA signature (ethers), the same simplification
// already used for x402 and AP2 in this kit. field names (checkout-session
// id/status, payment_data/credential, signing_keys-style webhook
// signatures, the `extends` capability-negotiation field, the
// `User-Signals` header) track the public UCP overview spec and ACP/Stripe
// docs; see docs/FINDINGS.md #15-#19 for sourcing.
const { ethers } = require("ethers");

function makeCredential({ wallet, sessionId, amount }) {
  return {
    credentialId: "cred_" + ethers.hexlify(ethers.randomBytes(8)).slice(2),
    sessionId,
    payerId: wallet.address,
    amount,
    nonce: ethers.hexlify(ethers.randomBytes(16)),
  };
}

const canonicalCredential = (c) =>
  JSON.stringify({ credentialId: c.credentialId, sessionId: c.sessionId, payerId: c.payerId, amount: c.amount, nonce: c.nonce });

async function signCredential(wallet, credential) {
  return wallet.signMessage(canonicalCredential(credential));
}

function makeWebhookEvent({ orderId, status }) {
  return { orderId, status, timestamp: Date.now() };
}

const canonicalWebhook = (e) => JSON.stringify({ orderId: e.orderId, status: e.status, timestamp: e.timestamp });

async function signWebhook(wallet, event) {
  return wallet.signMessage(canonicalWebhook(event));
}

// ACP-style risk-signal-bearing checkout request. `canonicalRiskRequest`
// takes an explicit `coverHeader` flag because that's exactly finding
// #18's variable: whether the signed payload includes the User-Signals
// header value or not.
const canonicalRiskRequest = (payload, userSignalsHeader, coverHeader) =>
  coverHeader ? JSON.stringify({ ...payload, userSignals: userSignalsHeader }) : JSON.stringify(payload);

async function signRiskRequest(wallet, payload, userSignalsHeader, coverHeader) {
  return wallet.signMessage(canonicalRiskRequest(payload, userSignalsHeader, coverHeader));
}

module.exports = {
  makeCredential,
  canonicalCredential,
  signCredential,
  makeWebhookEvent,
  canonicalWebhook,
  signWebhook,
  canonicalRiskRequest,
  signRiskRequest,
};
