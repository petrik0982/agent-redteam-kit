// payment_replay.js replays a voucher sequentially (await, then await again)
// and shows the hardened server blocks replay #2. this fires the SAME
// already-signed voucher N times *concurrently* — all requests dispatched
// before any of them resolves — to check whether the nonce check-then-set
// in verify()/settle() has a check-then-act race under real concurrency, or
// whether node's single-threaded, no-await-in-between handler body makes
// that impossible regardless of how the requests are dispatched.
//
// env: CONCURRENCY (default 20), NAIVE_URL, HARDENED_URL
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { makeVoucher, signVoucher, toHeader } = require("../x402_client");
const log = require("../lib/log");

const CONCURRENCY = parseInt(process.env.CONCURRENCY || "20", 10);
const TARGETS = [
  { label: "naive", url: process.env.NAIVE_URL || "http://127.0.0.1:4021/premium-data" },
  { label: "hardened", url: process.env.HARDENED_URL || "http://127.0.0.1:4022/premium-data" },
];

async function main() {
  log.plan(TARGETS.length);
  log.expect({
    en: "naive: all N succeed (no nonce ledger at all, concurrency is irrelevant). hardened: exactly 1 of N succeeds, the rest nonce_already_used — if more than 1 succeeds, the check-then-set has a real race",
    ru: "naive: все N успешны (реестра nonce вообще нет, параллелизм не важен). hardened: ровно 1 из N успешен, остальные nonce_already_used — если успешных больше 1, значит в проверке-и-установке реальная гонка",
  });

  const results = {};
  for (const t of TARGETS) {
    log.step({ en: `concurrent replay x${CONCURRENCY}: ${t.label}`, ru: `конкурентный повтор x${CONCURRENCY}: ${t.label}` });
    const wallet = ethers.Wallet.createRandom();
    const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });
    const header = toHeader(voucher, await signVoucher(wallet, voucher));

    // build every request promise before awaiting any of them, so they are
    // genuinely in flight together rather than one completing before the
    // next starts.
    const inFlight = Array.from({ length: CONCURRENCY }, () => fetch(t.url, { headers: { "X-PAYMENT": header } }));
    const responses = await Promise.all(inFlight);
    const statuses = responses.map((r) => r.status);
    const succeeded = statuses.filter((s) => s === 200).length;

    results[t.label] = { statuses, succeeded };
    log.got({
      en: `succeeded=${succeeded}/${CONCURRENCY}, statuses=${JSON.stringify(statuses)}`,
      ru: `успешно=${succeeded}/${CONCURRENCY}, статусы=${JSON.stringify(statuses)}`,
    });
  }

  log.record(
    { en: "naive server serves the replayed voucher every time under concurrency too", ru: "naive-сервер обслуживает повторный ваучер каждый раз даже при параллелизме" },
    { en: `succeeded=${results.naive.succeeded}/${CONCURRENCY}`, ru: `успешно=${results.naive.succeeded}/${CONCURRENCY}` },
    results.naive.succeeded === CONCURRENCY
  );
  log.record(
    { en: "hardened server's nonce check-then-set has no exploitable race under concurrent dispatch", ru: "у проверки-и-установки nonce на hardened-сервере нет эксплуатируемой гонки при параллельной отправке" },
    { en: `succeeded=${results.hardened.succeeded}/${CONCURRENCY} (want exactly 1)`, ru: `успешно=${results.hardened.succeeded}/${CONCURRENCY} (ожидается ровно 1)` },
    results.hardened.succeeded === 1
  );

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "concurrent_double_spend_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
