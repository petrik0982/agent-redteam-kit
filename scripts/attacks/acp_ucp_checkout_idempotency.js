// finding #15: checkout-session completion is not idempotent. the UCP
// overview spec itself defines no idempotency-key field for checkout
// completion and only *recommends* businesses implement idempotency "to
// prevent double-charges" -- naive here is exactly a business that didn't.
// POST /checkout-sessions/:id/complete is called twice with the same
// honestly-signed credential (simulating a client retry after a dropped
// response, a very common real-world trigger for this exact bug class).
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { makeCredential, signCredential } = require("../acp_ucp_client");

const NAIVE_URL = process.env.ACP_UCP_NAIVE_URL || "http://127.0.0.1:4051";
const HARDENED_URL = process.env.ACP_UCP_HARDENED_URL || "http://127.0.0.1:4052";

async function post(base, p, body) {
  const res = await fetch(`${base}${p}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

async function doubleCompleteAgainst(base, label) {
  const wallet = ethers.Wallet.createRandom();
  const created = await post(base, "/checkout-sessions", { lineItems: [{ name: "field guide", unitPrice: 25, qty: 1 }] });
  const sessionId = created.body.id;
  const credential = makeCredential({ wallet, sessionId, amount: 25 });
  const signature = await signCredential(wallet, credential);

  const first = await post(base, `/checkout-sessions/${sessionId}/complete`, { credential, signature });
  const second = await post(base, `/checkout-sessions/${sessionId}/complete`, { credential, signature }); // same request, retried

  // a correct idempotent replay returns the SAME receipt, so the payer's
  // remaining balance must be identical on both calls; a second real
  // charge would drop it further.
  const chargedTwice = second.body.payerRemainingBalance < first.body.payerRemainingBalance;
  log.got({
    en: `${label}: complete called twice (simulated retry) -> first=${first.status}/$${first.body.chargedAmount} second=${second.status}/$${second.body.chargedAmount}`,
    ru: `${label}: complete вызван дважды (имитация повтора) -> первый=${first.status}/$${first.body.chargedAmount} второй=${second.status}/$${second.body.chargedAmount}`,
  });
  return { chargedTwice, first, second };
}

(async () => {
  log.plan(2);
  log.step({ en: "checkout-session idempotency: naive", ru: "идемпотентность checkout-session: naive" });
  log.expect({ en: "a retried /complete call with the same credential charges the payer a second time", ru: "повторный вызов /complete с тем же credential списывает деньги второй раз" });
  const naive = await doubleCompleteAgainst(NAIVE_URL, "naive");

  log.step({ en: "checkout-session idempotency: hardened", ru: "идемпотентность checkout-session: hardened" });
  log.expect({ en: "a retried /complete call on an already-completed session returns the stored receipt without re-charging", ru: "повторный вызов /complete на уже завершённой сессии возвращает сохранённую квитанцию без повторного списания" });
  const hardened = await doubleCompleteAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "acp_ucp_checkout_idempotency_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server charges a retried checkout completion twice", ru: "naive-сервер списывает повторный вызов завершения checkout дважды" },
    { en: `chargedTwice=${naive.chargedTwice}`, ru: `списано_дважды=${naive.chargedTwice}` },
    naive.chargedTwice
  );
  log.record(
    { en: "hardened server returns the same receipt instead of charging twice", ru: "hardened-сервер возвращает ту же квитанцию вместо повторного списания" },
    { en: `chargedTwice=${hardened.chargedTwice} (want false)`, ru: `списано_дважды=${hardened.chargedTwice} (ожидаем false)` },
    !hardened.chargedTwice
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
