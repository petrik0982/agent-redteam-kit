// finding #18: signature doesn't cover the User-Signals header. ACP's own
// checkout-risk docs say explicitly: "for signed requests, check that the
// signature covers user-signals." naive here signs/verifies only the JSON
// body, so the User-Signals header -- which a merchant's risk engine uses
// to decide whether to trust the request as a real customer rather than a
// bot or a higher-risk actor -- can be swapped after signing without
// invalidating the signature at all.
const { ethers } = require("ethers");
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");
const { canonicalRiskRequest } = require("../acp_ucp_client");

const NAIVE_URL = process.env.ACP_UCP_NAIVE_URL || "http://127.0.0.1:4051";
const HARDENED_URL = process.env.ACP_UCP_HARDENED_URL || "http://127.0.0.1:4052";

async function postWithHeader(base, p, body, userSignals) {
  const res = await fetch(`${base}${p}`, {
    method: "POST",
    headers: { "content-type": "application/json", "User-Signals": userSignals },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

async function tamperAgainst(base, label, signatureCoversHeader) {
  const wallet = ethers.Wallet.createRandom();
  const payload = { payerId: wallet.address, amount: 42 };
  const trustedHeader = "ip-country=US;asn=15169"; // looks like an ordinary US residential/ISP request
  const signature = await wallet.signMessage(canonicalRiskRequest(payload, trustedHeader, signatureCoversHeader));

  // request actually SENT uses a different header -- e.g. an ASN associated
  // with known bot/datacenter traffic -- while keeping the same signature
  const spoofedHeader = "ip-country=NG;asn=64512;flag=datacenter-exit-node";
  const result = await postWithHeader(base, "/acp/risk-signal-checkout", { payload, signature }, spoofedHeader);
  const spoofAccepted = result.status === 200;

  log.got({
    en: `${label}: signed under "${trustedHeader}", sent with "${spoofedHeader}" -> status=${result.status} (${spoofAccepted ? "spoofed header accepted" : "rejected"})`,
    ru: `${label}: подписано с "${trustedHeader}", отправлено с "${spoofedHeader}" -> статус=${result.status} (${spoofAccepted ? "поддельный заголовок принят" : "отклонено"})`,
  });
  return { spoofAccepted, result };
}

(async () => {
  log.plan(2);
  log.step({ en: "User-Signals header tamper: naive", ru: "подмена заголовка User-Signals: naive" });
  log.expect({ en: "the signature only covers the JSON body, so a swapped risk-signal header after signing still verifies", ru: "подпись покрывает только JSON-тело, поэтому подменённый после подписания заголовок риск-сигналов всё равно проходит проверку" });
  const naive = await tamperAgainst(NAIVE_URL, "naive", false);

  log.step({ en: "User-Signals header tamper: hardened", ru: "подмена заголовка User-Signals: hardened" });
  log.expect({ en: "the signature covers the header value too, so swapping it after signing invalidates the signature", ru: "подпись покрывает и значение заголовка, поэтому его подмена после подписания делает подпись невалидной" });
  const hardened = await tamperAgainst(HARDENED_URL, "hardened", true);

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "acp_risk_signal_header_tamper_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server accepts a request whose User-Signals header was swapped after signing", ru: "naive-сервер принимает запрос с подменённым после подписания заголовком User-Signals" },
    { en: `spoofAccepted=${naive.spoofAccepted}`, ru: `подмена_принята=${naive.spoofAccepted}` },
    naive.spoofAccepted
  );
  log.record(
    { en: "hardened server rejects the request once the covered header no longer matches what was signed", ru: "hardened-сервер отклоняет запрос, как только покрытый подписью заголовок перестаёт совпадать с подписанным" },
    { en: `spoofAccepted=${hardened.spoofAccepted} (want false)`, ru: `подмена_принята=${hardened.spoofAccepted} (ожидаем false)` },
    !hardened.spoofAccepted
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
