// finding #12: stale pre-authorization honored. in the human-not-present
// (delegated) flow, the user signs an intent mandate with a TTL -- "buy
// concert tickets under $100, but only if this authorization is still
// fresh." here the intent mandate's expiresAt is already in the past by
// the time the agent builds and submits a cart against it, yet the naive
// processor never reads the intent mandate's own expiry at all -- only the
// cart and payment mandate signatures are checked.
//
// the risk this models -- a stale pre-authorization being honored after the
// context/timing it was granted under has lapsed -- is exactly what
// arXiv:2602.06345 groups with replay under "context-binding failures."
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

async function staleAgainst(url, label) {
  const wallet = ethers.Wallet.createRandom();
  const intentMandate = makeIntentMandate({
    wallet,
    maxAmount: 100,
    allowedCategories: ["event_tickets"],
    naturalLanguageIntent: "buy concert tickets the moment they go on sale, under $100",
    ttlMs: -5_000, // already expired 5s ago by the time anyone signs against it
  });
  const bundle = await honestDelegatedBundle({
    wallet,
    intentMandate,
    payeeId: "merchant-a",
    category: "event_tickets",
    items: [{ name: "concert ticket", unitPrice: 80, qty: 1 }],
  });

  const result = await post(url, bundle);
  const honoredStaleIntent = result.status === 200;
  log.got({
    en: `${label}: intent expired ${-intentMandate.expiresAt + Date.now()}ms ago, cart submitted anyway -> status=${result.status} (${honoredStaleIntent ? "charged" : "rejected"})`,
    ru: `${label}: intent истёк ${-intentMandate.expiresAt + Date.now()}мс назад, корзина всё равно отправлена -> статус=${result.status} (${honoredStaleIntent ? "списано" : "отклонено"})`,
  });
  return { label, honoredStaleIntent, result };
}

(async () => {
  log.plan(2);
  log.step({ en: "stale intent mandate: naive", ru: "просроченный intent-мандат: naive" });
  log.expect({ en: "a cart built against an already-expired intent mandate is still charged -- the intent's own expiresAt is never checked", ru: "корзина, построенная на уже истёкшем intent-мандате, всё равно списывается -- expiresAt самого intent никогда не проверяется" });
  const naive = await staleAgainst(NAIVE_URL, "naive");

  log.step({ en: "stale intent mandate: hardened", ru: "просроченный intent-мандат: hardened" });
  log.expect({ en: "the processor checks the intent mandate's own expiresAt and rejects", ru: "процессор проверяет собственный expiresAt intent-мандата и отклоняет" });
  const hardened = await staleAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "ap2_stale_intent_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server honors a cart generated against an already-expired intent mandate", ru: "naive-сервер принимает корзину, построенную на уже истёкшем intent-мандате" },
    { en: `honoredStaleIntent=${naive.honoredStaleIntent}`, ru: `принял_просроченный=${naive.honoredStaleIntent}` },
    naive.honoredStaleIntent
  );
  log.record(
    { en: "hardened server rejects a cart whose own intent mandate has expired", ru: "hardened-сервер отклоняет корзину с истёкшим intent-мандатом" },
    { en: `honoredStaleIntent=${hardened.honoredStaleIntent} (want false)`, ru: `принял_просроченный=${hardened.honoredStaleIntent} (ожидаем false)` },
    !hardened.honoredStaleIntent
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
