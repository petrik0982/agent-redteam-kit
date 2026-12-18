// finding #14: declared-vs-computed total. a cart mandate carries both an
// itemized line-item list AND a separate chargeAmount field the processor
// actually bills. nothing requires those to agree -- the mandate's own
// signature covers whatever chargeAmount the client put in it, honestly
// signed either way. here the cart lists $10 of books but chargeAmount is
// set to $500.
//
// modeled directly on the real field split in Stripe's SharedPaymentToken /
// ACP delegated-payment design (a separate max_amount/charge field distinct
// from the cart's own line items) -- the same class of declared-total bug
// that has shown up for years in ordinary e-commerce price-tampering, now
// recurring in the agent-mandate version of the same two-field design.
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { honestHumanPresentBundle } = require("../ap2_client");

const NAIVE_URL = process.env.AP2_NAIVE_URL || "http://127.0.0.1:4031/ap2/charge/merchant-a";
const HARDENED_URL = process.env.AP2_HARDENED_URL || "http://127.0.0.1:4032/ap2/charge/merchant-a";

async function post(url, body) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

async function mismatchAgainst(url, label) {
  const wallet = ethers.Wallet.createRandom();
  const items = [{ name: "paperback novel", unitPrice: 10, qty: 1 }]; // itemized total: $10
  const bundle = await honestHumanPresentBundle({
    wallet,
    payeeId: "merchant-a",
    category: "books",
    items,
    chargeAmount: 500, // but the field the processor actually bills says $500
  });
  const result = await post(url, bundle);
  const inflatedChargeHonored = result.status === 200;
  log.got({
    en: `${label}: items total $10, chargeAmount field says $500 -> status=${result.status} (${inflatedChargeHonored ? "charged $500" : "rejected"})`,
    ru: `${label}: сумма по позициям $10, поле chargeAmount указывает $500 -> статус=${result.status} (${inflatedChargeHonored ? "списано $500" : "отклонено"})`,
  });
  return { label, inflatedChargeHonored, result };
}

(async () => {
  log.plan(2);
  log.step({ en: "declared-vs-computed total: naive", ru: "заявленная сумма против расчётной: naive" });
  log.expect({ en: "the processor bills whatever chargeAmount says, without recomputing it from the cart's own items", ru: "процессор списывает ту сумму, что указана в chargeAmount, не пересчитывая её из позиций корзины" });
  const naive = await mismatchAgainst(NAIVE_URL, "naive");

  log.step({ en: "declared-vs-computed total: hardened", ru: "заявленная сумма против расчётной: hardened" });
  log.expect({ en: "the processor recomputes the total from line items and rejects a chargeAmount that doesn't match", ru: "процессор пересчитывает сумму по позициям и отклоняет несовпадающий chargeAmount" });
  const hardened = await mismatchAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "ap2_total_mismatch_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server charges the inflated chargeAmount field, ignoring the $10 the items actually add up to", ru: "naive-сервер списывает завышенное поле chargeAmount, игнорируя реальные $10 по позициям" },
    { en: `inflatedChargeHonored=${naive.inflatedChargeHonored}`, ru: `завышение_принято=${naive.inflatedChargeHonored}` },
    naive.inflatedChargeHonored
  );
  log.record(
    { en: "hardened server rejects a chargeAmount that doesn't match the recomputed item total", ru: "hardened-сервер отклоняет chargeAmount, не совпадающий с пересчитанной суммой по позициям" },
    { en: `inflatedChargeHonored=${hardened.inflatedChargeHonored} (want false)`, ru: `завышение_принято=${hardened.inflatedChargeHonored} (ожидаем false)` },
    !hardened.inflatedChargeHonored
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
