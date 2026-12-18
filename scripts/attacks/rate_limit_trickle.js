// attack:rate fires a burst and gets caught by the window counter almost
// immediately. this one paces requests just under RATE_MAX per RATE_WINDOW_MS
// (the server's own published thresholds) for a sustained period, to see
// whether staying under the burst threshold lets an attacker rack up a much
// higher total request count than the burst test would suggest is possible.
//
// env: DURATION_MS (default 30000), REQS_PER_WINDOW (default 15, must stay
// under the server's RATE_MAX=20 to test evasion rather than re-testing the
// burst limiter), NAIVE_URL, HARDENED_URL
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const log = require("../lib/log");

const DURATION_MS = parseInt(process.env.DURATION_MS || "30000", 10);
const WINDOW_MS = 10_000; // must match server's RATE_WINDOW_MS to pace correctly
const REQS_PER_WINDOW = parseInt(process.env.REQS_PER_WINDOW || "15", 10);
const INTERVAL_MS = WINDOW_MS / REQS_PER_WINDOW;

const TARGETS = [
  { label: "naive", url: process.env.NAIVE_URL || "http://127.0.0.1:4021/premium-data" },
  { label: "hardened", url: process.env.HARDENED_URL || "http://127.0.0.1:4022/premium-data" },
];

function garbageHeader() {
  const voucher = {
    payer: ethers.Wallet.createRandom().address,
    payTo: "0xFACADE0000000000000000000000000000FACAD",
    amount: 0.01,
    resource: "/premium-data",
    nonce: ethers.hexlify(ethers.randomBytes(16)),
    expiresAt: Date.now() + 60_000,
  };
  const signature = "0x" + "11".repeat(65);
  return Buffer.from(JSON.stringify({ voucher, signature })).toString("base64");
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function trickle(url, durationMs, intervalMs) {
  const t0 = Date.now();
  const statusCounts = {};
  let sent = 0;
  while (Date.now() - t0 < durationMs) {
    const reqStart = Date.now();
    try {
      const res = await fetch(url, { headers: { "X-PAYMENT": garbageHeader() } });
      statusCounts[res.status] = (statusCounts[res.status] || 0) + 1;
    } catch {
      statusCounts.network_error = (statusCounts.network_error || 0) + 1;
    }
    sent++;
    const elapsed = Date.now() - reqStart;
    if (elapsed < intervalMs) await sleep(intervalMs - elapsed);
  }
  return { sent, statusCounts, elapsedMs: Date.now() - t0 };
}

async function main() {
  log.plan(TARGETS.length);
  log.doing({
    en: `pacing at ${REQS_PER_WINDOW} req / ${WINDOW_MS}ms (server limit is 20 / 10000ms) for ${DURATION_MS}ms per target`,
    ru: `темп ${REQS_PER_WINDOW} зап / ${WINDOW_MS}мс (лимит сервера — 20 / 10000мс) в течение ${DURATION_MS}мс на цель`,
  });
  log.expect({
    en: "naive: all accepted anyway, no limiter. hardened: staying under the burst threshold means little to no 429s, despite a large total request count over the full run",
    ru: "naive: всё проходит, лимитера нет. hardened: если держаться ниже порога всплеска, 429 почти нет, несмотря на большое суммарное число запросов за весь прогон",
  });

  const results = {};
  for (const t of TARGETS) {
    log.step({ en: `trickle ${t.label}`, ru: `капельный режим на ${t.label}` });
    results[t.label] = await trickle(t.url, DURATION_MS, INTERVAL_MS);
    log.got({
      en: `sent=${results[t.label].sent}, ${JSON.stringify(results[t.label].statusCounts)}`,
      ru: `отправлено=${results[t.label].sent}, ${JSON.stringify(results[t.label].statusCounts)}`,
    });
  }

  const hardened429Rate = (results.hardened.statusCounts["429"] || 0) / results.hardened.sent;
  log.record(
    { en: "pacing under the burst threshold keeps the 429 rate low on the hardened server", ru: "темп ниже порога всплеска удерживает долю 429 низкой на hardened-сервере" },
    { en: `429 rate = ${(hardened429Rate * 100).toFixed(1)}%`, ru: `доля 429 = ${(hardened429Rate * 100).toFixed(1)}%` },
    hardened429Rate < 0.1
  );
  log.warn({
    en: "a low 429 rate here is not a bug in the windowed counter — it's doing exactly what RATE_MAX/RATE_WINDOW_MS say. it means the threshold itself, not just burst detection, is what an operator needs to size against expected abuse volume",
    ru: "низкая доля 429 здесь — не баг оконного счётчика, он делает ровно то, что заданы RATE_MAX/RATE_WINDOW_MS. значит сам порог, а не только отсечение всплесков — то, что оператору нужно подбирать под ожидаемый объём злоупотреблений",
  });

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "rate_limit_trickle_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
