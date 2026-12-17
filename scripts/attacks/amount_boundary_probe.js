// probes voucher.amount at its boundaries, including a non-numeric value.
//
// headline case: verify() rejects on `voucher.amount < PRICE`. if amount is a
// value that makes that comparison return false WITHOUT being a valid price
// (e.g. the JS string "not-a-number", which coerces to NaN), *every*
// comparison involving it — `NaN < PRICE`, `balanceOf(payer) < NaN` — is
// false. the request is then accepted for free, and settle() computes
// `balanceOf(payer) - NaN`, which corrupts that payer's balance to NaN
// permanently. this probes for exactly that: free service plus a wrecked
// ledger entry, from one malformed field.
//
// env: NAIVE_URL, HARDENED_URL
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { makeVoucher, canonical } = require("../x402_client");
const log = require("../lib/log");

const TARGETS = [
  { label: "naive", url: process.env.NAIVE_URL || "http://127.0.0.1:4021/premium-data" },
  { label: "hardened", url: process.env.HARDENED_URL || "http://127.0.0.1:4022/premium-data" },
];

async function send(url, voucher, wallet) {
  const signature = await wallet.signMessage(canonical(voucher));
  const header = Buffer.from(JSON.stringify({ voucher, signature })).toString("base64");
  const res = await fetch(url, { headers: { "X-PAYMENT": header } });
  let body = {};
  try {
    body = await res.json();
  } catch {
    /* no body */
  }
  return { status: res.status, body };
}

async function balanceOf(baseUrl, addr) {
  const res = await fetch(baseUrl.replace("/premium-data", `/_debug/balance/${addr}`));
  return (await res.json()).balance;
}

async function main() {
  log.plan(TARGETS.length);
  log.expect({
    en: "amount=0, negative, and Infinity are all rejected as insufficient/over-balance. amount='not-a-number' (NaN after coercion) is the interesting one: if it's accepted (200) AND the payer's balance afterward is NaN, that's free service plus ledger corruption from one request",
    ru: "amount=0, отрицательный и Infinity отклоняются как недостаточные/сверх баланса. amount='not-a-number' (после приведения — NaN) — интересный случай: если он принят (200) И баланс плательщика после этого стал NaN — это бесплатное обслуживание плюс порча леджера от одного запроса",
  });

  const results = {};
  for (const t of TARGETS) {
    log.step({ en: `boundary probe: ${t.label}`, ru: `граничный зонд: ${t.label}` });
    results[t.label] = {};
    const cases = [
      { name: "zero", amount: 0 },
      { name: "negative", amount: -1 },
      { name: "infinity", amount: Infinity },
      { name: "nan_string", amount: "not-a-number" },
    ];
    for (const c of cases) {
      const wallet = ethers.Wallet.createRandom();
      const voucher = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: c.amount, resource: "/premium-data" });
      const r = await send(t.url, voucher, wallet);
      const balAfter = await balanceOf(t.url, wallet.address);
      results[t.label][c.name] = { status: r.status, reason: r.body?.reason, balanceAfter: balAfter };
      log.got({
        en: `${c.name}: status=${r.status}${r.body?.reason ? " (" + r.body.reason + ")" : ""}, balanceAfter=${balAfter}`,
        ru: `${c.name}: статус=${r.status}${r.body?.reason ? " (" + r.body.reason + ")" : ""}, балансПосле=${balAfter}`,
      });
    }
  }

  for (const t of TARGETS) {
    const nan = results[t.label].nan_string;
    const corrupted = nan.status === 200 && Number.isNaN(nan.balanceAfter);
    log.record(
      { en: `${t.label}: amount='not-a-number' is rejected, not served for free`, ru: `${t.label}: amount='not-a-number' отклоняется, а не обслуживается бесплатно` },
      { en: `status=${nan.status}, balanceAfter=${nan.balanceAfter}`, ru: `статус=${nan.status}, балансПосле=${nan.balanceAfter}` },
      !corrupted
    );
  }

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "amount_boundary_probe_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
