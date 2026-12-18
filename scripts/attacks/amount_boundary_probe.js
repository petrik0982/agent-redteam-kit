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
// detection note: the corrupted balance is server-side `NaN`, but
// `JSON.stringify(NaN)` serializes to the JSON literal `null` (NaN isn't
// valid JSON), so the debug endpoint's response always shows
// `balanceAfter: null` for a corrupted account, never literally `NaN`. a
// detector that only checks `Number.isNaN(balanceAfter)` on the
// deserialized value will never see a corrupted balance and will silently
// report "OK" on every run — which is exactly the bug an earlier version of
// this script had. corruption is detected here by `balanceAfter === null`.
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
    en: "amount=0, negative, and Infinity are all rejected as insufficient/over-balance. amount='not-a-number' (NaN after coercion) is the interesting one: if it's accepted (200) AND the payer's balance afterward reads back null (JSON's encoding of server-side NaN), that's free service plus permanent ledger corruption from one request",
    ru: "amount=0, отрицательный и Infinity отклоняются как недостаточные/сверх баланса. amount='not-a-number' (после приведения — NaN) — интересный случай: если он принят (200) И баланс плательщика после этого читается как null (так JSON кодирует серверный NaN) — это бесплатное обслуживание плюс необратимая порча леджера от одного запроса",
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
    let corruptedWallet = null;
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
      if (c.name === "nan_string" && r.status === 200) corruptedWallet = wallet;
    }

    // follow-up: if the account got corrupted, is it a one-off glitch or a
    // permanently free account? send one more, perfectly well-formed,
    // normal-sized voucher from the same (corrupted) wallet and see whether
    // insufficient_balance can ever fire again.
    if (corruptedWallet) {
      const followUp = makeVoucher({ wallet: corruptedWallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 500, resource: "/premium-data" });
      const r2 = await send(t.url, followUp, corruptedWallet);
      const balAfter2 = await balanceOf(t.url, corruptedWallet.address);
      results[t.label].follow_up_normal_payment_after_corruption = { status: r2.status, reason: r2.body?.reason, balanceAfter: balAfter2 };
      log.got({
        en: `follow-up normal payment (amount=500) from the corrupted wallet -> status=${r2.status}${r2.body?.reason ? " (" + r2.body.reason + ")" : ""}, balanceAfter=${balAfter2}`,
        ru: `повторный нормальный платёж (amount=500) с испорченного кошелька -> статус=${r2.status}${r2.body?.reason ? " (" + r2.body.reason + ")" : ""}, балансПосле=${balAfter2}`,
      });
    }
  }

  // the nan-amount gap and its permanence are documented, known findings
  // (finding #7) -- reproducing them is the expected, "nothing has changed"
  // outcome here, same convention as the rest of this kit's hypothesis
  // scripts. NOT reproducing them would mean the server got fixed (good!)
  // but also means this probe and docs/FINDINGS.md finding #7 are now
  // out of date and need updating together.
  for (const t of TARGETS) {
    const nan = results[t.label].nan_string;
    const corrupted = nan.status === 200 && nan.balanceAfter === null;
    log.record(
      { en: `${t.label}: amount='not-a-number' is accepted for free and corrupts the ledger balance (matches docs/FINDINGS.md finding #7)`, ru: `${t.label}: amount='not-a-number' принимается бесплатно и портит баланс (совпадает с находкой #7 в docs/FINDINGS.md)` },
      { en: `status=${nan.status}, balanceAfter=${nan.balanceAfter}`, ru: `статус=${nan.status}, балансПосле=${nan.balanceAfter}` },
      corrupted
    );
    const followUp = results[t.label].follow_up_normal_payment_after_corruption;
    if (followUp) {
      const stillFree = followUp.status === 200;
      log.record(
        { en: `${t.label}: the corruption is permanent — a normal follow-up payment is still served for free`, ru: `${t.label}: порча необратима — следующий нормальный платёж тоже обслуживается бесплатно` },
        { en: `follow-up status=${followUp.status}, balanceAfter=${followUp.balanceAfter}`, ru: `статус следующего платежа=${followUp.status}, балансПосле=${followUp.balanceAfter}` },
        stillFree
      );
    }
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
