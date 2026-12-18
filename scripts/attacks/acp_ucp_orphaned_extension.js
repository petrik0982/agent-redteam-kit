// finding #16: orphaned extension survives capability negotiation. the UCP
// overview spec's own negotiation rule is a two-step, repeated process:
// keep capabilities whose name matches the platform's, THEN remove any
// extension whose `extends` parent isn't in the active set, repeating
// until stable. naive here implements only the name-intersection step --
// a very natural reading of "the business keeps capabilities the platform
// also supports" that skips the orphaned-extension pass.
//
// here the business advertises a base capability and an extension of it,
// but the platform's own declared capability list names only the
// extension (not its base) -- an entirely plausible platform profile, not
// a forged one. correctly negotiated, the extension should never survive
// without its base; naive leaves it active anyway.
const fs = require("fs");
const path = require("path");
const log = require("../lib/log");

const NAIVE_URL = process.env.ACP_UCP_NAIVE_URL || "http://127.0.0.1:4051";
const HARDENED_URL = process.env.ACP_UCP_HARDENED_URL || "http://127.0.0.1:4052";

async function post(base, p, body) {
  const res = await fetch(`${base}${p}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

const businessCapabilities = [
  { name: "dev.ucp.shopping" },
  { name: "dev.ucp.shopping.installments", extends: "dev.ucp.shopping" },
];
const platformCapabilityNames = ["dev.ucp.shopping.installments"]; // base never declared

async function negotiateAgainst(base, label) {
  const result = await post(base, "/ucp/negotiate", { businessCapabilities, platformCapabilityNames });
  const active = result.body.active.map((c) => c.name);
  const orphanSurvived = active.includes("dev.ucp.shopping.installments") && !active.includes("dev.ucp.shopping");
  log.got({
    en: `${label}: active capabilities = [${active.join(", ") || "(none)"}] (${orphanSurvived ? "orphaned extension active" : "orphan removed"})`,
    ru: `${label}: активные capability = [${active.join(", ") || "(нет)"}] (${orphanSurvived ? "осиротевшее расширение активно" : "сирота удалена"})`,
  });
  return { orphanSurvived, result };
}

(async () => {
  log.plan(2);
  log.step({ en: "orphaned extension: naive", ru: "осиротевшее расширение: naive" });
  log.expect({ en: "the installments extension stays active even though its base 'dev.ucp.shopping' capability was never negotiated", ru: "расширение installments остаётся активным, хотя его базовая capability 'dev.ucp.shopping' никогда не была согласована" });
  const naive = await negotiateAgainst(NAIVE_URL, "naive");

  log.step({ en: "orphaned extension: hardened", ru: "осиротевшее расширение: hardened" });
  log.expect({ en: "the fixed-point removal pass drops the extension because its 'extends' parent isn't active", ru: "проход с удалением до неподвижной точки убирает расширение, т.к. его родитель из 'extends' не активен" });
  const hardened = await negotiateAgainst(HARDENED_URL, "hardened");

  fs.writeFileSync(path.join(__dirname, "..", "..", "docs", "acp_ucp_orphaned_extension_result.json"), JSON.stringify({ naive, hardened }, null, 2));

  log.record(
    { en: "naive server's single-pass negotiation leaves an orphaned extension active", ru: "однопроходное согласование на naive-сервере оставляет осиротевшее расширение активным" },
    { en: `orphanSurvived=${naive.orphanSurvived}`, ru: `сирота_жива=${naive.orphanSurvived}` },
    naive.orphanSurvived
  );
  log.record(
    { en: "hardened server's fixed-point pass removes the orphaned extension", ru: "проход до неподвижной точки на hardened-сервере убирает осиротевшее расширение" },
    { en: `orphanSurvived=${hardened.orphanSurvived} (want false)`, ru: `сирота_жива=${hardened.orphanSurvived} (ожидаем false)` },
    !hardened.orphanSurvived
  );

  process.exitCode = log.summary() ? 0 : 1;
})();
