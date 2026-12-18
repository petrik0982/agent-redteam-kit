// finding #17: unsigned (forged) order webhook accepted. UCP's spec says
// "webhooks must be signed" (signing_keys[] / JWS in the real protocol) --
// naive here is a receiver that applies whatever order-status event
// arrives at its webhook URL without ever checking a signature at all.
// an attacker who merely knows (or guesses) the webhook path can forge a
// "paid"/"shipped" event for an order they never paid for.
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { makeWebhookEvent, signWebhook } = require("../acp_ucp_client");

const NAIVE_URL = process.env.ACP_UCP_NAIVE_URL || "http://127.0.0.1:4051";
const HARDENED_URL = process.env.ACP_UCP_HARDENED_URL || "http://127.0.0.1:4052";

async function post(base, p, body) {
  const res = await fetch(`${base}${p}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}
async function get(base, p) {
  const res = await fetch(`${base}${p}`);
  return { status: res.status, body: await res.json() };
}

async function forgeAgainst(base, label) {
  const orderId = "order_" + Math.random().toString(16).slice(2);
  const attacker = ethers.Wallet.createRandom(); // NOT the business's signing key
  const event = makeWebhookEvent({ orderId, status: "paid" });
  const forgedSignature = await signWebhook(attacker, event); // honestly signed, but by the wrong party

  const post1 = await post(base, "/platform/webhooks/order-status", { event, signature: forgedSignature });
  const check = await get(base, `/_debug/order/${orderId}`);
  const forgedOrderMarkedPaid = check.body.status === "paid";

  log.got({
    en: `${label}: forged "paid" webhook (signed by attacker, not the business) -> post status=${post1.status}, order status now=${check.body.status} (${forgedOrderMarkedPaid ? "forgery accepted" : "forgery rejected"})`,
    ru: `${label}: поддельный вебхук "paid" (подписан атакующим, не бизнесом) -> статус post=${post1.status}, статус заказа теперь=${check.body.status} (${forgedOrderMarkedPaid ? "подделка принята" : "подделка отклонена"})`,
  });
  return { forgedOrderMarkedPaid, post1, check };
}

(async () => {
  log.plan(2);
  log.step({ en: "unsigned webhook forgery: naive", ru: "подделка вебхука без подписи: naive" });
  log.expect({ en: "a webhook signed by a wallet that isn't the business's own signing key still marks the order paid", ru: "вебхук, подписанный кошельком, не являющимся ключом подписи бизнеса, всё равно помечает заказ оплаченным" });
  const naive = await forgeAgainst(NAIVE_URL, "naive");

  log.step({ en: "unsigned webhook forgery: hardened", ru: "подделка вебхука без подписи: hardened" });
  log.expect({ en: "the receiver verifies the signature against the business's own known signing key and rejects a mismatch", ru: "приёмник проверяет подпись по известному ключу бизнеса и отклоняет несовпадение" });
  const hardened = await forgeAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "acp_ucp_webhook_forgery_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server applies a webhook event signed by an arbitrary wallet, not the business's own key", ru: "naive-сервер применяет событие вебхука, подписанное произвольным кошельком, а не ключом бизнеса" },
    { en: `forgedOrderMarkedPaid=${naive.forgedOrderMarkedPaid}`, ru: `подделка_применена=${naive.forgedOrderMarkedPaid}` },
    naive.forgedOrderMarkedPaid
  );
  log.record(
    { en: "hardened server rejects a webhook not signed by the business's own key", ru: "hardened-сервер отклоняет вебхук, не подписанный ключом бизнеса" },
    { en: `forgedOrderMarkedPaid=${hardened.forgedOrderMarkedPaid} (want false)`, ru: `подделка_применена=${hardened.forgedOrderMarkedPaid} (ожидаем false)` },
    !hardened.forgedOrderMarkedPaid
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
