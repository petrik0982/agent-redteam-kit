// minimal AP2-shape merchant payment processor: receives a signed
// {intentMandate?, cartMandate, paymentMandate} bundle at
// POST /ap2/charge/:merchantId and decides whether to move money.
//
// not the real AP2 wire format (see scripts/ap2_client.js) -- reimplements
// the same mandate-chain primitive to probe the failure modes the public
// threat research flags: replay, context binding, stale pre-authorization,
// scope creep, and declared-vs-computed totals. see docs/FINDINGS.md #10-14.
//
// HARDENED=1 turns on: payment-mandate consume-once ledger, payee/context
// binding, cart-total recomputation, intent-mandate expiry + scope checks.
const express = require("express");
const { ethers } = require("ethers");
const { canonicalIntent, canonicalCart, canonicalPayment } = require("../scripts/ap2_client");

const PORT = process.env.PORT || 4031;
const HARDENED = process.env.HARDENED === "1";

const balances = new Map();
const usedPaymentMandateIds = new Set();

const balanceOf = (addr) => {
  if (!balances.has(addr)) balances.set(addr, 10_000);
  return balances.get(addr);
};

function verifySig(canonicalString, signature, expectedSigner) {
  let recovered;
  try {
    recovered = ethers.verifyMessage(canonicalString, signature);
  } catch {
    return false;
  }
  return recovered.toLowerCase() === expectedSigner.toLowerCase();
}

function charge(req, res) {
  const { merchantId } = req.params;
  const { intentMandate, intentSignature, cartMandate, cartSignature, paymentMandate, paymentSignature } = req.body || {};

  if (!cartMandate || !cartSignature || !paymentMandate || !paymentSignature) {
    return res.status(400).json({ error: "missing mandate(s)" });
  }

  // --- baseline checks every variant performs: signatures + chain linkage ---
  if (!verifySig(canonicalCart(cartMandate), cartSignature, cartMandate.payerId)) {
    return res.status(402).json({ error: "cart_signature_invalid" });
  }
  if (!verifySig(canonicalPayment(paymentMandate), paymentSignature, paymentMandate.payerId)) {
    return res.status(402).json({ error: "payment_signature_invalid" });
  }
  if (paymentMandate.cartMandateId !== cartMandate.mandateId) {
    return res.status(402).json({ error: "payment_mandate_does_not_reference_this_cart" });
  }

  // --- finding #10: replay. naive never remembers a spent payment mandate. ---
  if (HARDENED && usedPaymentMandateIds.has(paymentMandate.mandateId)) {
    return res.status(402).json({ error: "payment_mandate_already_used" });
  }

  // --- finding #11: context redirect. naive never checks that the cart's
  // own payeeId matches the merchant endpoint it was actually submitted to.
  if (HARDENED && cartMandate.payeeId !== merchantId) {
    return res.status(402).json({ error: "payee_mismatch", cartPayee: cartMandate.payeeId, requestedMerchant: merchantId });
  }

  // --- finding #14: declared-vs-computed total. naive trusts chargeAmount
  // at face value instead of recomputing it from the cart's own line items.
  const computedTotal = (cartMandate.items || []).reduce((sum, i) => sum + i.unitPrice * i.qty, 0);
  if (HARDENED && cartMandate.chargeAmount !== computedTotal) {
    return res.status(402).json({ error: "charge_amount_does_not_match_items", declared: cartMandate.chargeAmount, computed: computedTotal });
  }

  // --- delegated (human-not-present) flow: intent mandate governs the cart ---
  if (paymentMandate.modality === "human_not_present") {
    if (!intentMandate || !intentSignature) {
      return res.status(402).json({ error: "intent_mandate_required_for_delegated_purchase" });
    }
    if (!verifySig(canonicalIntent(intentMandate), intentSignature, intentMandate.payerId)) {
      return res.status(402).json({ error: "intent_signature_invalid" });
    }
    if (cartMandate.intentMandateId !== intentMandate.mandateId) {
      return res.status(402).json({ error: "cart_does_not_reference_this_intent" });
    }

    // --- finding #12: stale pre-authorization. naive never reads the
    // intent mandate's own expiresAt -- an expired "go ahead and buy later"
    // is honored forever because only the cart's own createdAt is looked at
    // (and nothing even checks that).
    if (HARDENED && Date.now() > intentMandate.expiresAt) {
      return res.status(402).json({ error: "intent_mandate_expired" });
    }

    // --- finding #13: scope creep. naive never cross-checks the generated
    // cart against the constraints the user actually signed off on in the
    // intent mandate (amount cap, category allowlist).
    if (HARDENED && cartMandate.chargeAmount > intentMandate.maxAmount) {
      return res.status(402).json({ error: "exceeds_intent_max_amount", maxAmount: intentMandate.maxAmount, charged: cartMandate.chargeAmount });
    }
    if (HARDENED && !intentMandate.allowedCategories.includes(cartMandate.category)) {
      return res.status(402).json({ error: "category_not_authorized", allowed: intentMandate.allowedCategories, got: cartMandate.category });
    }
  }

  if (balanceOf(cartMandate.payerId) < cartMandate.chargeAmount) {
    return res.status(402).json({ error: "insufficient_balance" });
  }

  balances.set(cartMandate.payerId, balanceOf(cartMandate.payerId) - cartMandate.chargeAmount);
  if (HARDENED) usedPaymentMandateIds.add(paymentMandate.mandateId);

  res.status(200).json({
    receipt: "charged",
    merchantId,
    payerId: cartMandate.payerId,
    chargedAmount: cartMandate.chargeAmount,
    payerRemainingBalance: balanceOf(cartMandate.payerId),
  });
}

const app = express();
app.use(express.json());
app.post("/ap2/charge/:merchantId", charge);
app.get("/_debug/balance/:addr", (req, res) => res.json({ address: req.params.addr, balance: balanceOf(req.params.addr) }));

app.listen(PORT, "0.0.0.0", () => console.log(`ap2 mock processor (${HARDENED ? "hardened" : "naive"}) on :${PORT}`));
