// finding #10: AP2 mandate replay. the same cartMandate+paymentMandate
// bundle -- still honestly signed, nothing forged -- is submitted to the
// processor twice. naive charges it twice; hardened's payment-mandate
// consume-once ledger stops the second attempt.
//
// grounded in prior-work replay findings against AP2 v0.1 cited by
// arXiv:2608.23858 ("Beyond the Mandate") and the consume-once enforcement
// proposed by arXiv:2602.06345 ("Zero-Trust Runtime Verification... in AP2").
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

async function replayAgainst(url, label) {
  const wallet = ethers.Wallet.createRandom();
  const bundle = await honestHumanPresentBundle({
    wallet,
    payeeId: "merchant-a",
    category: "books",
    items: [{ name: "field guide", unitPrice: 25, qty: 1 }],
  });

  const first = await post(url, bundle);
  const second = await post(url, bundle); // identical bundle, resubmitted verbatim

  const bothCharged = first.status === 200 && second.status === 200;
  log.got({
    en: `${label}: first=${first.status} second=${second.status} (${bothCharged ? "charged twice" : "replay blocked"})`,
    ru: `${label}: первый=${first.status} второй=${second.status} (${bothCharged ? "списано дважды" : "повтор заблокирован"})`,
  });
  return { label, bothCharged, first, second };
}

(async () => {
  log.plan(2);
  log.step({ en: "mandate replay: naive", ru: "повтор мандата: naive" });
  log.expect({ en: "an honestly-signed cart+payment mandate bundle, resubmitted unchanged, is charged a second time", ru: "честно подписанный пакет cart+payment мандатов, отправленный повторно без изменений, списывается второй раз" });
  const naive = await replayAgainst(NAIVE_URL, "naive");

  log.step({ en: "mandate replay: hardened", ru: "повтор мандата: hardened" });
  log.expect({ en: "the second submission of the same paymentMandate.mandateId is rejected", ru: "повторная отправка того же paymentMandate.mandateId отклоняется" });
  const hardened = await replayAgainst(HARDENED_URL, "hardened");

  const results = { naive, hardened };
  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "ap2_mandate_replay_result.json"), JSON.stringify(results, null, 2));

  log.record(
    { en: "naive server charges the replayed mandate bundle twice", ru: "naive-сервер списывает повторно отправленный пакет мандатов дважды" },
    { en: `bothCharged=${naive.bothCharged}`, ru: `списано_дважды=${naive.bothCharged}` },
    naive.bothCharged
  );
  log.record(
    { en: "hardened server's payment-mandate consume-once ledger blocks the replay", ru: "одноразовый реестр payment-мандатов на hardened-сервере блокирует повтор" },
    { en: `bothCharged=${hardened.bothCharged} (want false)`, ru: `списано_дважды=${hardened.bothCharged} (ожидаем false)` },
    !hardened.bothCharged
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
