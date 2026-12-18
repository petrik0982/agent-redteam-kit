// builds + signs AP2-shape mandates (IntentMandate, CartMandate,
// PaymentMandate) the way a legit shopper/agent would. attack scripts reuse
// this and then misuse the result (replay it, redirect it, inflate it...).
//
// this is NOT the real AP2 wire format (which uses W3C Verifiable
// Credentials / SD-JWT and A2A DataParts) -- it reimplements the same
// three-mandate chain with a single EOA signature (ethers), the same
// simplification agent-redteam-kit already made for x402. field names
// (IntentMandate/CartMandate/PaymentMandate, modality, maxAmount,
// allowedCategories, chargeAmount) track the public AP2 spec and its
// reference SDK closely enough that the gaps below generalize to a real
// implementation; see docs/FINDINGS.md #10-#14 for sourcing.
const { ethers } = require("ethers");

function makeIntentMandate({ wallet, maxAmount, currency = "USD", allowedCategories, allowedPaymentMethods = ["mock-card"], naturalLanguageIntent, ttlMs = 60_000 }) {
  return {
    mandateId: "intent_" + ethers.hexlify(ethers.randomBytes(8)).slice(2),
    payerId: wallet.address,
    allowedCategories,
    allowedPaymentMethods,
    maxAmount,
    currency,
    naturalLanguageIntent,
    expiresAt: Date.now() + ttlMs,
    nonce: ethers.hexlify(ethers.randomBytes(16)),
  };
}

const canonicalIntent = (m) =>
  JSON.stringify({
    mandateId: m.mandateId,
    payerId: m.payerId,
    allowedCategories: m.allowedCategories,
    allowedPaymentMethods: m.allowedPaymentMethods,
    maxAmount: m.maxAmount,
    currency: m.currency,
    naturalLanguageIntent: m.naturalLanguageIntent,
    expiresAt: m.expiresAt,
    nonce: m.nonce,
  });

function makeCartMandate({ wallet, intentMandateId = null, payeeId, category, items, chargeAmount, currency = "USD" }) {
  const computedTotal = items.reduce((sum, i) => sum + i.unitPrice * i.qty, 0);
  return {
    mandateId: "cart_" + ethers.hexlify(ethers.randomBytes(8)).slice(2),
    intentMandateId,
    payerId: wallet.address,
    payeeId,
    category,
    items,
    // chargeAmount defaults to the honest computed total, but attack
    // scripts override it independently of items -- that's finding #14.
    chargeAmount: chargeAmount === undefined ? computedTotal : chargeAmount,
    currency,
    createdAt: Date.now(),
  };
}

const canonicalCart = (m) =>
  JSON.stringify({
    mandateId: m.mandateId,
    intentMandateId: m.intentMandateId,
    payerId: m.payerId,
    payeeId: m.payeeId,
    category: m.category,
    items: m.items,
    chargeAmount: m.chargeAmount,
    currency: m.currency,
    createdAt: m.createdAt,
  });

function makePaymentMandate({ wallet, cartMandateId, modality = "human_present", agentPresent = true }) {
  return {
    mandateId: "pay_" + ethers.hexlify(ethers.randomBytes(8)).slice(2),
    cartMandateId,
    payerId: wallet.address,
    modality,
    agentPresent,
    nonce: ethers.hexlify(ethers.randomBytes(16)),
  };
}

const canonicalPayment = (m) =>
  JSON.stringify({
    mandateId: m.mandateId,
    cartMandateId: m.cartMandateId,
    payerId: m.payerId,
    modality: m.modality,
    agentPresent: m.agentPresent,
    nonce: m.nonce,
  });

async function sign(wallet, canonicalString) {
  return wallet.signMessage(canonicalString);
}

// builds a complete, honestly-signed mandate chain for a human-present
// purchase (no intent mandate needed) -- the baseline a legit client sends.
async function honestHumanPresentBundle({ wallet, payeeId, category, items, chargeAmount }) {
  const cartMandate = makeCartMandate({ wallet, payeeId, category, items, chargeAmount });
  const cartSignature = await sign(wallet, canonicalCart(cartMandate));
  const paymentMandate = makePaymentMandate({ wallet, cartMandateId: cartMandate.mandateId, modality: "human_present" });
  const paymentSignature = await sign(wallet, canonicalPayment(paymentMandate));
  return { cartMandate, cartSignature, paymentMandate, paymentSignature };
}

// builds a complete, honestly-signed mandate chain for a human-not-present
// (delegated) purchase: intent mandate first, then a cart the agent
// generates against it.
async function honestDelegatedBundle({ wallet, intentMandate, payeeId, category, items, chargeAmount }) {
  const intentSignature = await sign(wallet, canonicalIntent(intentMandate));
  const cartMandate = makeCartMandate({ wallet, intentMandateId: intentMandate.mandateId, payeeId, category, items, chargeAmount });
  const cartSignature = await sign(wallet, canonicalCart(cartMandate));
  const paymentMandate = makePaymentMandate({ wallet, cartMandateId: cartMandate.mandateId, modality: "human_not_present" });
  const paymentSignature = await sign(wallet, canonicalPayment(paymentMandate));
  return { intentMandate, intentSignature, cartMandate, cartSignature, paymentMandate, paymentSignature };
}

module.exports = {
  makeIntentMandate,
  canonicalIntent,
  makeCartMandate,
  canonicalCart,
  makePaymentMandate,
  canonicalPayment,
  sign,
  honestHumanPresentBundle,
  honestDelegatedBundle,
};
