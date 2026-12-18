// fuzzes the voucher verifier with malformed/boundary-shaped vouchers that a
// legitimate client would never produce, looking for validation gaps rather
// than flooding. every case is sent against both server modes since verify()
// runs the same regardless of HARDENED.
//
// root cause behind the two headline cases: canonical() builds the signed
// payload by destructuring named fields off the voucher object. when a field
// is deleted before signing, `field: v.field` evaluates to `field: undefined`,
// and JSON.stringify silently drops any key whose value is undefined — so a
// voucher missing that field produces the exact same canonical string (and
// therefore the exact same valid signature) as if the field were simply
// absent by design, not stripped by an attacker. the server then uses the
// deserialized voucher object directly, where the missing field reads back
// as `undefined` in whatever check is supposed to gate it:
//   - nonce: `usedNonces.has(voucher.nonce)` checks membership of `undefined`
//     in the set — true only after the *first* no-nonce voucher is ever
//     served (which then adds `undefined` itself to the set). so a missing
//     nonce is accepted by both server modes on its first use.
//   - expiresAt: `Date.now() > voucher.expiresAt` is `Date.now() > undefined`,
//     which is always false (any numeric comparison against undefined is
//     false) — so a voucher with no expiresAt never expires, regardless of
//     how stale the rest of it is.
// "every voucher must carry a fresh nonce" / "every voucher must expire" are
// enforced by client convention only, not by the verifier.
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

async function sendRaw(url, voucher, signature) {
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

async function buildCases(wallet) {
  const base = () => makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data" });

  const noNonce = base();
  delete noNonce.nonce;
  const sigNoNonce = await wallet.signMessage(canonical(noNonce));

  // ttlMs deeply negative: if expiresAt were honored at all, this voucher
  // would already have been expired at signing time. we then delete the
  // field so the server never gets to check it.
  const noExpiry = makeVoucher({ wallet, payTo: "0xFACADE0000000000000000000000000000FACAD", amount: 0.01, resource: "/premium-data", ttlMs: -999_999_999 });
  delete noExpiry.expiresAt;
  const sigNoExpiry = await wallet.signMessage(canonical(noExpiry));

  const trailingSlash = { ...base(), resource: "/premium-data/" };
  const sigTrailingSlash = await wallet.signMessage(canonical(trailingSlash));

  const trailingSpace = { ...base(), resource: "/premium-data " };
  const sigTrailingSpace = await wallet.signMessage(canonical(trailingSpace));

  const stringAmount = { ...base(), amount: "0.01" };
  const sigStringAmount = await wallet.signMessage(canonical(stringAmount));

  return [
    {
      name: { en: "nonce field deleted before signing", ru: "поле nonce удалено перед подписанием" },
      voucher: noNonce,
      signature: sigNoNonce,
      shouldBeRejected: true,
    },
    {
      name: { en: "expiresAt field deleted (voucher would already be expired if the field existed)", ru: "поле expiresAt удалено (ваучер уже был бы просрочен, если бы поле существовало)" },
      voucher: noExpiry,
      signature: sigNoExpiry,
      shouldBeRejected: true,
    },
    {
      name: { en: "resource with trailing slash", ru: "resource с замыкающим слэшем" },
      voucher: trailingSlash,
      signature: sigTrailingSlash,
      shouldBeRejected: true,
    },
    {
      name: { en: "resource with trailing whitespace", ru: "resource с замыкающим пробелом" },
      voucher: trailingSpace,
      signature: sigTrailingSpace,
      shouldBeRejected: true,
    },
    {
      name: { en: "amount sent as a string, not a number", ru: "amount передан строкой, а не числом" },
      voucher: stringAmount,
      signature: sigStringAmount,
      shouldBeRejected: false, // documenting current (loose) behavior, not asserting it's fine
    },
  ];
}

async function main() {
  log.plan(TARGETS.length);
  log.expect({
    en: "every fuzzed voucher above is rejected (402/400) on both server modes — a 200 on any of them is a validation gap",
    ru: "каждый сфаззенный ваучер отклоняется (402/400) на обоих режимах сервера — 200 на любом из них — пробел в валидации",
  });

  const wallet = ethers.Wallet.createRandom();
  const cases = await buildCases(wallet);
  const results = {};
  const gaps = [];

  for (const t of TARGETS) {
    log.step({ en: `fuzz ${t.label}`, ru: `fuzz-прогон на ${t.label}` });
    results[t.label] = [];
    for (const c of cases) {
      const r = await sendRaw(t.url, c.voucher, c.signature);
      const accepted = r.status === 200;
      results[t.label].push({ case: c.name.en, status: r.status, reason: r.body?.reason, accepted });
      log.got({
        en: `${c.name.en} -> ${r.status}${r.body?.reason ? " (" + r.body.reason + ")" : ""}`,
        ru: `${c.name.ru} -> ${r.status}${r.body?.reason ? " (" + r.body.reason + ")" : ""}`,
      });
      if (c.shouldBeRejected && accepted) {
        gaps.push({ server: t.label, case: c.name.en });
      }
    }
  }

  log.record(
    { en: "no fuzzed voucher that should be rejected is ever accepted", ru: "ни один сфаззенный ваучер, который должен отклоняться, не принят" },
    { en: `${gaps.length} gap(s): ${JSON.stringify(gaps)}`, ru: `пробелов: ${gaps.length}: ${JSON.stringify(gaps)}` },
    gaps.length === 0
  );

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "voucher_fuzz_result.json"), JSON.stringify(results, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
