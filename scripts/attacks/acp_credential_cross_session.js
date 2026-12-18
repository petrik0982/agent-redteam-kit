// finding #19: delegated-payment credential reused across checkout
// sessions. ACP's own docs: "the customer consents only to the specific
// transaction, so the credential shouldn't be reused or saved for another
// purchase." this is not the byte-for-byte replay already covered in
// finding #10 (AP2) or #15 (same-session retry) -- here an honestly-signed
// credential minted for session A's cart/amount is submitted against a
// DIFFERENT checkout session B, with its own different cart and amount.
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

async function crossSessionAgainst(base, label) {
  const wallet = ethers.Wallet.createRandom();

  const sessionA = await post(base, "/checkout-sessions", { lineItems: [{ name: "paperback", unitPrice: 12, qty: 1 }] });
  const sessionB = await post(base, "/checkout-sessions", { lineItems: [{ name: "espresso machine", unitPrice: 400, qty: 1 }] });

  // credential honestly minted and signed FOR session A's $12 cart...
  const credential = makeCredential({ wallet, sessionId: sessionA.body.id, amount: 12 });
  const signature = await signCredential(wallet, credential);

  // ...but submitted to complete session B's unrelated $400 cart instead
  const result = await post(base, `/checkout-sessions/${sessionB.body.id}/complete`, { credential, signature });
  const crossSessionHonored = result.status === 200;

  log.got({
    en: `${label}: credential minted for session A ($12 cart) submitted to complete session B ($400 cart) -> status=${result.status} (${crossSessionHonored ? "session B charged" : "rejected"})`,
    ru: `${label}: credential, выпущенный для сессии A (корзина $12), отправлен для завершения сессии B (корзина $400) -> статус=${result.status} (${crossSessionHonored ? "сессия B оплачена" : "отклонено"})`,
  });
  return { crossSessionHonored, result };
}

(async () => {
  log.plan(2);
  log.step({ en: "cross-session credential reuse: naive", ru: "переиспользование credential между сессиями: naive" });
  log.expect({ en: "a credential signed for one checkout session's cart completes an entirely different session", ru: "credential, подписанный для корзины одной сессии, завершает совершенно другую сессию" });
  const naive = await crossSessionAgainst(NAIVE_URL, "naive");

  log.step({ en: "cross-session credential reuse: hardened", ru: "переиспользование credential между сессиями: hardened" });
  log.expect({ en: "the processor checks the credential's own sessionId against the session being completed and rejects a mismatch", ru: "процессор сверяет собственный sessionId credential с завершаемой сессией и отклоняет при несовпадении" });
  const hardened = await crossSessionAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "acp_credential_cross_session_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server completes an unrelated $400 session using a credential signed for a $12 session", ru: "naive-сервер завершает несвязанную сессию на $400, используя credential, подписанный для сессии на $12" },
    { en: `crossSessionHonored=${naive.crossSessionHonored}`, ru: `межсессионное_принято=${naive.crossSessionHonored}` },
    naive.crossSessionHonored
  );
  log.record(
    { en: "hardened server enforces that a credential only completes the session it was actually minted for", ru: "hardened-сервер следит, что credential завершает только ту сессию, для которой был выпущен" },
    { en: `crossSessionHonored=${hardened.crossSessionHonored} (want false)`, ru: `межсессионное_принято=${hardened.crossSessionHonored} (ожидаем false)` },
    !hardened.crossSessionHonored
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
