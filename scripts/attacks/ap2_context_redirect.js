// finding #11: context redirect. a cart mandate the user signed off on for
// merchant-a is replayed verbatim against merchant-b's charge endpoint.
// nothing is forged -- it's the same valid signature, submitted to a
// different context than the one the user actually authorized.
//
// named as "context-redirect attacks" in arXiv:2602.06345 ("Zero-Trust
// Runtime Verification... Mitigating Replay and Context-Binding Failures in
// AP2"): a valid mandate signature alone doesn't prove the transaction
// matches the context the user actually approved.
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { honestHumanPresentBundle } = require("../ap2_client");

const base = (url) => url.replace(/\/merchant-[a-z]$/, "");
const NAIVE_BASE = base(process.env.AP2_NAIVE_URL || "http://127.0.0.1:4031/ap2/charge/merchant-a");
const HARDENED_BASE = base(process.env.AP2_HARDENED_URL || "http://127.0.0.1:4032/ap2/charge/merchant-a");

async function post(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

async function redirectAgainst(base, label) {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({
    wallet,
    payeeId: "merchant-a", // the user authorized THIS merchant, in the cart mandate itself
    category: "books",
    items: [{ name: "field guide", unitPrice: 25, qty: 1 }],
  });

  // submitted to a DIFFERENT merchant's charge endpoint -- same signed bundle
  const redirected = await post(`${base}/merchant-b`, bundle);
  const paidWrongMerchant = redirected.status === 200;
  log.got({
    en: `${label}: cart authorized for merchant-a submitted to merchant-b -> status=${redirected.status} (${paidWrongMerchant ? "merchant-b got paid" : "rejected"})`,
    ru: `${label}: корзина, одобренная для merchant-a, отправлена в merchant-b -> статус=${redirected.status} (${paidWrongMerchant ? "merchant-b получил оплату" : "отклонено"})`,
  });
  return { label, paidWrongMerchant, redirected };
}

(async () => {
  log.plan(2);
  log.step({ en: "context redirect: naive", ru: "подмена контекста: naive" });
  log.expect({ en: "a cart mandate whose own payeeId is merchant-a is accepted when submitted to merchant-b's endpoint", ru: "мандат корзины с payeeId=merchant-a принимается при отправке на эндпоинт merchant-b" });
  const naive = await redirectAgainst(NAIVE_BASE, "naive");

  log.step({ en: "context redirect: hardened", ru: "подмена контекста: hardened" });
  log.expect({ en: "the processor checks cartMandate.payeeId against the endpoint it was actually submitted to, and rejects the mismatch", ru: "процессор сверяет cartMandate.payeeId с реальным эндпоинтом отправки и отклоняет при несовпадении" });
  const hardened = await redirectAgainst(HARDENED_BASE, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "ap2_context_redirect_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server pays merchant-b using a cart the user only authorized for merchant-a", ru: "naive-сервер платит merchant-b, используя корзину, одобренную пользователем только для merchant-a" },
    { en: `paidWrongMerchant=${naive.paidWrongMerchant}`, ru: `оплачено_не_тому=${naive.paidWrongMerchant}` },
    naive.paidWrongMerchant
  );
  log.record(
    { en: "hardened server's payee/context binding check blocks the redirect", ru: "проверка привязки payee/контекста на hardened-сервере блокирует подмену" },
    { en: `paidWrongMerchant=${hardened.paidWrongMerchant} (want false)`, ru: `оплачено_не_тому=${hardened.paidWrongMerchant} (ожидаем false)` },
    !hardened.paidWrongMerchant
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
