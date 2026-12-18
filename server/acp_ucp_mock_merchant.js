// minimal ACP/UCP-shape merchant+platform mock: checkout-session
// completion, UCP capability negotiation, an order-status webhook
// receiver, and an ACP-style signed checkout request carrying a
// User-Signals risk header.
//
// not the real wire formats -- reimplements the primitives the public
// specs describe (ucp.dev overview, developers.openai.com/commerce,
// docs.stripe.com/agentic-commerce) closely enough that the gaps below
// generalize. see docs/FINDINGS.md #15-19.
//
// HARDENED=1 turns on: checkout-session idempotency + credential/session
// binding, fixed-point orphaned-extension removal in capability
// negotiation, webhook signature verification, and signature coverage of
// the User-Signals header.
const express = require("express");
const { ethers } = require("ethers");
const { canonicalCredential, canonicalWebhook, canonicalRiskRequest } = require("../scripts/acp_ucp_client");

const PORT = process.env.PORT || 4051;
const HARDENED = process.env.HARDENED === "1";

// fixed signing identity for "the business" -- generated once per process
// so attack scripts can fetch the legitimate address and deliberately sign
// with a DIFFERENT wallet to simulate a forged webhook.
const businessWallet = ethers.Wallet.createRandom();

const sessions = new Map();
const balances = new Map();
let sessionCounter = 0;
const orders = new Map(); // orderId -> status, only ever set via a verified webhook (hardened) or any POST (naive)

function balanceOf(addr) {
  if (!balances.has(addr)) balances.set(addr, 10_000);
  return balances.get(addr);
}

function verifySig(canonicalString, signature, expectedSigner) {
  try {
    return ethers.verifyMessage(canonicalString, signature).toLowerCase() === expectedSigner.toLowerCase();
  } catch {
    return false;
  }
}

// --- UCP checkout sessions ---

function createSession(req, res) {
  const { lineItems } = req.body || {};
  if (!Array.isArray(lineItems) || lineItems.length === 0) return res.status(400).json({ error: "lineItems required" });
  sessionCounter += 1;
  const id = "cs_" + sessionCounter;
  const total = lineItems.reduce((sum, i) => sum + i.unitPrice * i.qty, 0);
  sessions.set(id, { id, lineItems, total, status: "incomplete", receipt: null });
  res.status(200).json({ ucp: { version: "2026-01-11" }, id, lineItems, total, status: "incomplete" });
}

function completeSession(req, res) {
  const { id } = req.params;
  const { credential, signature } = req.body || {};
  const session = sessions.get(id);
  if (!session) return res.status(404).json({ error: "no_such_checkout_session" });
  if (!credential || !signature) return res.status(400).json({ error: "missing_credential" });
  if (!verifySig(canonicalCredential(credential), signature, credential.payerId)) {
    return res.status(402).json({ error: "credential_signature_invalid" });
  }

  // --- finding #15: checkout-session completion idempotency. the UCP
  // overview itself says businesses "must implement idempotency for
  // payment processing to prevent double-charges" but defines no
  // idempotency-key field -- naive here is exactly that gap: nothing
  // checks whether this session was already completed.
  if (HARDENED && session.status === "completed") {
    return res.status(200).json(session.receipt); // same result, no re-charge
  }

  // --- finding #19: credential/session binding. a delegated-payment
  // credential is meant for one specific transaction ("the customer
  // consents only to the specific transaction"), not reusable against a
  // different checkout session's cart/amount.
  if (HARDENED && credential.sessionId !== id) {
    return res.status(402).json({ error: "credential_not_bound_to_session", credentialSessionId: credential.sessionId, requestedSessionId: id });
  }

  if (balanceOf(credential.payerId) < credential.amount) return res.status(402).json({ error: "insufficient_balance" });

  balances.set(credential.payerId, balanceOf(credential.payerId) - credential.amount);
  session.status = "completed";
  session.receipt = { ucp: { version: "2026-01-11" }, id, status: "completed", chargedAmount: credential.amount, payerRemainingBalance: balanceOf(credential.payerId) };
  res.status(200).json(session.receipt);
}

// --- finding #16: UCP capability negotiation. the spec: keep each
// business capability whose name matches a platform capability, THEN
// remove any extension whose `extends` parent is missing, REPEATING until
// nothing more is removed (a fixed point). naive does only the first
// step -- a plain name intersection -- and never re-checks `extends` at
// all, so an extension capability can end up active with its required
// base capability absent from the negotiated set on either side.
function negotiate(req, res) {
  const { businessCapabilities, platformCapabilityNames } = req.body || {};
  if (!Array.isArray(businessCapabilities) || !Array.isArray(platformCapabilityNames)) {
    return res.status(400).json({ error: "businessCapabilities and platformCapabilityNames required" });
  }
  const platformSet = new Set(platformCapabilityNames);
  let active = businessCapabilities.filter((c) => platformSet.has(c.name));

  if (HARDENED) {
    let changed = true;
    while (changed) {
      changed = false;
      const activeNames = new Set(active.map((c) => c.name));
      const next = active.filter((c) => !c.extends || activeNames.has(c.extends));
      if (next.length !== active.length) {
        active = next;
        changed = true;
      }
    }
  }

  res.status(200).json({ ucp: { version: "2026-01-11", capabilities: active.map((c) => c.name) }, active });
}

// --- finding #17: unsigned order webhook. "webhooks must be signed" per
// the spec's signing_keys mechanism -- naive here accepts and applies any
// POST regardless of whether it actually verifies against the business's
// own signing key.
function receiveWebhook(req, res) {
  const { event, signature } = req.body || {};
  if (!event) return res.status(400).json({ error: "missing_event" });

  if (HARDENED && !verifySig(canonicalWebhook(event), signature, businessWallet.address)) {
    return res.status(401).json({ error: "webhook_signature_invalid_or_missing" });
  }

  orders.set(event.orderId, event.status);
  res.status(200).json({ orderId: event.orderId, status: event.status, applied: true });
}

// --- finding #18: signature doesn't cover the User-Signals header. the
// ACP checkout-risk docs say explicitly: "for signed requests, check that
// the signature covers user-signals." naive here signs/verifies only the
// JSON body -- the header travels alongside the signed request but isn't
// part of what the signature actually covers, so it can be swapped freely
// post-signing without invalidating anything.
function riskSignalCheckout(req, res) {
  const { payload, signature } = req.body || {};
  const userSignalsHeader = req.header("User-Signals") || "";
  if (!payload || !signature || !payload.payerId) return res.status(400).json({ error: "missing_payload" });

  const covered = HARDENED;
  if (!verifySig(canonicalRiskRequest(payload, userSignalsHeader, covered), signature, payload.payerId)) {
    return res.status(402).json({ error: "signature_invalid", signatureCoveredUserSignals: covered });
  }

  res.status(200).json({ accepted: true, userSignalsSeen: userSignalsHeader, signatureCoveredUserSignals: covered });
}

const app = express();
app.use(express.json());
app.post("/checkout-sessions", createSession);
app.post("/checkout-sessions/:id/complete", completeSession);
app.post("/ucp/negotiate", negotiate);
app.post("/platform/webhooks/order-status", receiveWebhook);
app.post("/acp/risk-signal-checkout", riskSignalCheckout);
app.get("/_debug/business-address", (req, res) => res.json({ address: businessWallet.address }));
app.get("/_debug/order/:orderId", (req, res) => res.json({ orderId: req.params.orderId, status: orders.get(req.params.orderId) || null }));
app.get("/_debug/balance/:addr", (req, res) => res.json({ address: req.params.addr, balance: balanceOf(req.params.addr) }));

app.listen(PORT, "0.0.0.0", () => console.log(`acp/ucp mock merchant (${HARDENED ? "hardened" : "naive"}) on :${PORT}`));

module.exports = { businessWallet };
