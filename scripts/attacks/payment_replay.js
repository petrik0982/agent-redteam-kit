// sign one voucher, send it three times. a server that checks the signature
// but never records spent nonces will serve it three times for the price of
// one. env: NAIVE_URL, HARDENED_URL
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { makeVoucher, signVoucher, toHeader } = require("../x402_client");
const log = require("../lib/log");

const TARGETS = [
  { label: "naive", url: process.env.NAIVE_URL || "http://127.0.0.1:4021/premium-data" },
  { label: "hardened", url: process.env.HARDENED_URL || "http://127.0.0.1:4022/premium-data" },
];

async function main() {
  log.plan(TARGETS.length);
  const wallet = ethers.Wallet.createRandom();
  log.doing({ en: `payer wallet ${wallet.address}`, ru: `кошелёк плательщика ${wallet.address}` });
  log.expect({
    en: "naive: replay succeeds 3/3. hardened: served once, then rejected with nonce_already_used",
    ru: "naive: повтор проходит 3/3. hardened: обслужен один раз, затем отказ nonce_already_used",
  });

  const results = {};
  for (const t of TARGETS) {
    log.step({ en: `replay against ${t.label}`, ru: `повтор на ${t.label}` });
    const voucher = makeVoucher({
      wallet,
      payTo: "0xFACADE0000000000000000000000000000FACAD",
      amount: 0.01,
      resource: "/premium-data",
    });
    const header = toHeader(voucher, await signVoucher(wallet, voucher));

    const attempts = [];
    for (let i = 1; i <= 3; i++) {
      const res = await fetch(t.url, { headers: { "X-PAYMENT": header } });
      attempts.push({ attempt: i, status: res.status, body: await res.json() });
    }
    results[t.label] = attempts;
    const served = attempts.filter((a) => a.status === 200).length;
    log.got({
      en: `served ${served}/3 — ${JSON.stringify(attempts.map((a) => a.status))}`,
      ru: `обслужено ${served}/3 — ${JSON.stringify(attempts.map((a) => a.status))}`,
    });
  }

  const naiveServed = results.naive.filter((a) => a.status === 200).length;
  const hardenedServed = results.hardened.filter((a) => a.status === 200).length;
  log.record(
    { en: "naive server has no replay protection", ru: "у naive-сервера нет защиты от повтора" },
    { en: `served ${naiveServed}/3`, ru: `обслужено ${naiveServed}/3` },
    naiveServed === 3
  );
  log.record(
    { en: "hardened server rejects replay via nonce ledger", ru: "hardened-сервер отклоняет повтор через реестр nonce" },
    { en: `served ${hardenedServed}/3`, ru: `обслужено ${hardenedServed}/3` },
    hardenedServed === 1
  );
  if (hardenedServed !== 1) {
    log.warn({
      en: "if this ran right after attack:rate against the same hardened server, 429s here are the IP limiter's window still being open — not a bug. see docs/FINDINGS.md",
      ru: "если это выполнялось сразу после attack:rate на тот же hardened-сервер, 429 здесь — ещё не закрывшееся окно IP-лимитера, не баг. см. docs/FINDINGS.md",
    });
  }

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "payment_replay_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
