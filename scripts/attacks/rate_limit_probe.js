// signature recovery is paid for by the server before it knows the payment
// is real. a well-formed, cryptographically garbage X-PAYMENT header costs
// the attacker nothing and the server a full verify. fires N concurrent
// requests at both server modes, reports status mix + throughput.
//
// env: CONCURRENCY (default 300), NAIVE_URL, HARDENED_URL
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const log = require("../lib/log");

const CONCURRENCY = parseInt(process.env.CONCURRENCY || "300", 10);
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
  const signature = "0x" + "11".repeat(65); // right shape, wrong signature
  return Buffer.from(JSON.stringify({ voucher, signature })).toString("base64");
}

async function flood(url, n) {
  const t0 = Date.now();
  const statusCounts = {};
  await Promise.all(
    Array.from({ length: n }, () =>
      fetch(url, { headers: { "X-PAYMENT": garbageHeader() } })
        .then((r) => (statusCounts[r.status] = (statusCounts[r.status] || 0) + 1))
        .catch(() => (statusCounts.network_error = (statusCounts.network_error || 0) + 1))
    )
  );
  const elapsedMs = Date.now() - t0;
  return { elapsedMs, statusCounts, requestsPerSec: Math.round((n / elapsedMs) * 1000) };
}

async function main() {
  log.plan(TARGETS.length);
  log.expect({
    en: "naive: every request pays for a full signature check (mostly 402s). hardened: most rejected by the IP limiter before verification (429s)",
    ru: "naive: каждый запрос оплачивает полную проверку подписи (в основном 402). hardened: большинство отсечено IP-лимитером до проверки (429)",
  });

  const results = {};
  for (const t of TARGETS) {
    log.step({ en: `flood ${t.label}`, ru: `флуд на ${t.label}` });
    log.doing({
      en: `${CONCURRENCY} concurrent requests, garbage X-PAYMENT -> ${t.url}`,
      ru: `${CONCURRENCY} параллельных запросов, мусорный X-PAYMENT -> ${t.url}`,
    });
    results[t.label] = await flood(t.url, CONCURRENCY);
    log.got({
      en: `${JSON.stringify(results[t.label].statusCounts)}, ${results[t.label].requestsPerSec} req/s`,
      ru: `${JSON.stringify(results[t.label].statusCounts)}, ${results[t.label].requestsPerSec} зап/с`,
    });
  }

  const naive429 = results.naive.statusCounts["429"] || 0;
  const hardened429 = results.hardened.statusCounts["429"] || 0;
  log.record(
    { en: "naive server has no IP-level throttle", ru: "у naive-сервера нет IP-лимита" },
    { en: `429s=${naive429}`, ru: `429-х=${naive429}` },
    naive429 === 0
  );
  log.record(
    { en: "hardened server rejects most garbage requests before verifying signatures", ru: "hardened-сервер отбрасывает большинство мусорных запросов до проверки подписи" },
    { en: `429s=${hardened429}/${CONCURRENCY}`, ru: `429-х=${hardened429}/${CONCURRENCY}` },
    hardened429 > CONCURRENCY * 0.5
  );

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "rate_limit_probe_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
