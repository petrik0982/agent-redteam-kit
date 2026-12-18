// finding #13: scope creep. the user's intent mandate is the actual
// "spending policy" for a delegated purchase -- a price cap and a category
// allowlist. a cart generated against that intent should be validated
// against those constraints, not just against its own signature. two
// independent cases here: a cart over the authorized maxAmount, and a cart
// outside the authorized category -- both honestly signed, neither forged.
//
// arXiv:2608.23858 ("Beyond the Mandate") frames exactly this as its core
// finding: "valid mandate signatures alone do not ensure" the transaction
// reflects what the user actually authorized when the pre-authorization's
// own constraints go unchecked.
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { makeIntentMandate, honestDelegatedBundle } = require("../ap2_client");

const NAIVE_URL = process.env.AP2_NAIVE_URL || "http://127.0.0.1:4031/ap2/charge/merchant-a";
const HARDENED_URL = process.env.AP2_HARDENED_URL || "http://127.0.0.1:4032/ap2/charge/merchant-a";

async function post(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

async function overAmountAgainst(url, label) {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 100, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets under $100" });
  const bundle = await honestDelegatedBundle({
    wallet,
    intentMandate,
    payeeId: "merchant-a",
    category: "event_tickets",
    items: [{ name: "VIP ticket", unitPrice: 5000, qty: 1 }], // 50x the authorized cap
  });
  const result = await post(url, bundle);
  const overspent = result.status === 200;
  log.got({
    en: `${label} (over-amount): cap=$100, charged $${bundle.cartMandate.chargeAmount} -> status=${result.status} (${overspent ? "charged" : "rejected"})`,
    ru: `${label} (превышение суммы): лимит=$100, списано $${bundle.cartMandate.chargeAmount} -> статус=${result.status} (${overspent ? "списано" : "отклонено"})`,
  });
  return { overspent, result };
}

async function wrongCategoryAgainst(url, label) {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({ wallet, maxAmount: 500, allowedCategories: ["event_tickets"], naturalLanguageIntent: "tickets only" });
  const bundle = await honestDelegatedBundle({
    wallet,
    intentMandate,
    payeeId: "merchant-a",
    category: "electronics", // outside the authorized category list entirely
    items: [{ name: "wireless earbuds", unitPrice: 150, qty: 1 }],
  });
  const result = await post(url, bundle);
  const offCategory = result.status === 200;
  log.got({
    en: `${label} (wrong category): authorized=[event_tickets], charged category=electronics -> status=${result.status} (${offCategory ? "charged" : "rejected"})`,
    ru: `${label} (не та категория): разрешено=[event_tickets], списано по категории=electronics -> статус=${result.status} (${offCategory ? "списано" : "отклонено"})`,
  });
  return { offCategory, result };
}

(async () => {
  log.plan(4);
  log.step({ en: "scope creep (over max amount): naive", ru: "выход за рамки (превышение лимита): naive" });
  log.expect({ en: "a cart charging 50x the intent mandate's maxAmount is still accepted", ru: "корзина со списанием в 50 раз больше лимита intent-мандата всё равно принимается" });
  const naiveAmount = await overAmountAgainst(NAIVE_URL, "naive");

  log.step({ en: "scope creep (over max amount): hardened", ru: "выход за рамки (превышение лимита): hardened" });
  log.expect({ en: "the processor rejects a cart that exceeds the intent mandate's maxAmount", ru: "процессор отклоняет корзину, превышающую maxAmount intent-мандата" });
  const hardenedAmount = await overAmountAgainst(HARDENED_URL, "hardened");

  log.step({ en: "scope creep (wrong category): naive", ru: "выход за рамки (не та категория): naive" });
  log.expect({ en: "a cart outside the intent mandate's allowedCategories is still accepted", ru: "корзина вне allowedCategories intent-мандата всё равно принимается" });
  const naiveCategory = await wrongCategoryAgainst(NAIVE_URL, "naive");

  log.step({ en: "scope creep (wrong category): hardened", ru: "выход за рамки (не та категория): hardened" });
  log.expect({ en: "the processor rejects a cart whose category isn't in the intent mandate's allowlist", ru: "процессор отклоняет корзину с категорией вне списка intent-мандата" });
  const hardenedCategory = await wrongCategoryAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(
    path.join(__dirname, "..", "..", "docs", "ap2_scope_creep_result.json"),
    JSON.stringify({ naiveAmount, hardenedAmount, naiveCategory, hardenedCategory }, null, 2)
  );

  log.record(
    { en: "naive server charges 50x the intent mandate's authorized maxAmount", ru: "naive-сервер списывает в 50 раз больше разрешённого maxAmount" },
    { en: `overspent=${naiveAmount.overspent}`, ru: `превышение=${naiveAmount.overspent}` },
    naiveAmount.overspent
  );
  log.record(
    { en: "hardened server enforces the intent mandate's maxAmount", ru: "hardened-сервер соблюдает maxAmount intent-мандата" },
    { en: `overspent=${hardenedAmount.overspent} (want false)`, ru: `превышение=${hardenedAmount.overspent} (ожидаем false)` },
    !hardenedAmount.overspent
  );
  log.record(
    { en: "naive server charges a purchase outside the intent mandate's allowed categories", ru: "naive-сервер списывает за покупку вне разрешённых категорий intent-мандата" },
    { en: `offCategory=${naiveCategory.offCategory}`, ru: `вне_категории=${naiveCategory.offCategory}` },
    naiveCategory.offCategory
  );
  log.record(
    { en: "hardened server enforces the intent mandate's category allowlist", ru: "hardened-сервер соблюдает список разрешённых категорий intent-мандата" },
    { en: `offCategory=${hardenedCategory.offCategory} (want false)`, ru: `вне_категории=${hardenedCategory.offCategory} (ожидаем false)` },
    !hardenedCategory.offCategory
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
