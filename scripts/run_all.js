// full pipeline, one command: compile -> local chain -> deploy -> both
// x402 servers -> every attack in sequence -> one aggregated report.
// LOG_LANG=ru for the Russian version you run yourself; CI and anyone
// pulling this from GitHub gets English by default.
//
// this is the thing you run when you just want the answer to "did
// everything still work the way docs/FINDINGS.md says it should" without
// opening four terminals by hand.
const { spawn, spawnSync } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");
const log = require("./lib/log");

const ROOT = path.join(__dirname, "..");
const CHAIN_PORT = parseInt(process.env.RUN_ALL_CHAIN_PORT || "8545", 10);
const RPC_URL = `http://127.0.0.1:${CHAIN_PORT}`;
const NAIVE_PORT = parseInt(process.env.RUN_ALL_NAIVE_PORT || "4021", 10);
const HARDENED_PORT = parseInt(process.env.RUN_ALL_HARDENED_PORT || "4022", 10);
const AP2_NAIVE_PORT = parseInt(process.env.RUN_ALL_AP2_NAIVE_PORT || "4041", 10);
const AP2_HARDENED_PORT = parseInt(process.env.RUN_ALL_AP2_HARDENED_PORT || "4042", 10);
const ACP_UCP_NAIVE_PORT = parseInt(process.env.RUN_ALL_ACP_UCP_NAIVE_PORT || "4061", 10);
const ACP_UCP_HARDENED_PORT = parseInt(process.env.RUN_ALL_ACP_UCP_HARDENED_PORT || "4062", 10);
const DEPLOYED_PATH = path.join(ROOT, "deployed.json");

const ATTACKS = [
  { id: "attack:sybil", script: "scripts/attacks/sybil_flood.js" },
  { id: "attack:rate", script: "scripts/attacks/rate_limit_probe.js" },
  { id: "attack:replay", script: "scripts/attacks/payment_replay.js" },
  { id: "attack:patient-sybil", script: "scripts/attacks/patient_sybil.js" },
  { id: "attack:voucher-fuzz", script: "scripts/attacks/voucher_fuzz.js" },
  { id: "attack:amount-boundary", script: "scripts/attacks/amount_boundary_probe.js" },
  // DURATION_MS overridden to 5s below (default 30s per target would make
  // run-all noticeably slower for a property that doesn't need the full
  // default duration to demonstrate).
  { id: "attack:rate-trickle", script: "scripts/attacks/rate_limit_trickle.js" },
  { id: "attack:double-spend", script: "scripts/attacks/concurrent_double_spend.js" },
  // no chain/x402 servers needed, runs its own throwaway local mock -- safe
  // to run anywhere in the sequence, placed last since it's unrelated to
  // the x402/ERC-8004 state the others share.
  { id: "attack:basic-auth-bruteforce", script: "scripts/attacks/basic_auth_bruteforce.js" },
  // AP2 mandate-chain attacks: own naive/hardened processor pair, started
  // separately below (not the x402 servers above). env vars are AP2_*
  // rather than the plain NAIVE_URL/HARDENED_URL the x402-era attacks use.
  { id: "attack:ap2-mandate-replay", script: "scripts/attacks/ap2_mandate_replay.js" },
  { id: "attack:ap2-context-redirect", script: "scripts/attacks/ap2_context_redirect.js" },
  { id: "attack:ap2-stale-intent", script: "scripts/attacks/ap2_stale_intent.js" },
  { id: "attack:ap2-scope-creep", script: "scripts/attacks/ap2_scope_creep.js" },
  { id: "attack:ap2-total-mismatch", script: "scripts/attacks/ap2_total_mismatch.js" },
  // ACP/UCP checkout-layer attacks: own naive/hardened merchant pair,
  // started separately below. env vars are ACP_UCP_*.
  { id: "attack:acp-ucp-idempotency", script: "scripts/attacks/acp_ucp_checkout_idempotency.js" },
  { id: "attack:acp-ucp-orphaned-extension", script: "scripts/attacks/acp_ucp_orphaned_extension.js" },
  { id: "attack:acp-ucp-webhook-forgery", script: "scripts/attacks/acp_ucp_webhook_forgery.js" },
  { id: "attack:acp-risk-signal-tamper", script: "scripts/attacks/acp_risk_signal_header_tamper.js" },
  { id: "attack:acp-cross-session", script: "scripts/attacks/acp_credential_cross_session.js" },
];

const procs = [];

// detached + killing the negative pid (the whole process group) — a plain
// p.kill() only signals the direct child. npx in particular re-execs into
// a grandchild node process that survives its immediate parent's death and
// is left running as an orphan otherwise (caught by hand while testing
// this script: a stray "hardhat node" kept listening after a run ended).
function spawnBg(cmd, args, env) {
  // "ignore" on purpose: the chain and servers are chatty (every mined
  // block, every request), and this script's own log.js output is the
  // report — their raw stdout would just bury it.
  const p = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: "ignore", detached: true });
  procs.push(p);
  return p;
}

function runFg(args, env) {
  const res = spawnSync(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: "inherit" });
  return res.status === 0;
}

function cleanup() {
  for (const p of procs) {
    try {
      process.kill(-p.pid, "SIGTERM");
    } catch {
      // already gone, or never got a pid
    }
  }
}

async function main() {
  log.plan(6 + ATTACKS.length);
  const results = [];

  log.step({ en: "compile contracts", ru: "компиляция контрактов" });
  const compileOk = runFg([path.join(ROOT, "scripts", "compile.js")]);
  log.record({ en: "contracts compiled", ru: "контракты скомпилированы" }, compileOk ? { en: "ok", ru: "ок" } : { en: "FAILED", ru: "ПРОВАЛ" }, compileOk);
  if (!compileOk) return finish(results);

  log.step({ en: "start local chain", ru: "запуск локальной сети" });
  spawnBg("npx", ["hardhat", "node", "--port", String(CHAIN_PORT)], {});
  const chainUp = runFg([path.join(ROOT, "scripts", "wait_for_chain.js")], { RPC_URL, WAIT_TIMEOUT_MS: "30000" });
  log.record({ en: "chain reachable", ru: "сеть доступна" }, chainUp ? RPC_URL : { en: "FAILED", ru: "ПРОВАЛ" }, chainUp);
  if (!chainUp) return finish(results);

  log.step({ en: "deploy contracts", ru: "развёртывание контрактов" });
  const deployOk = runFg([path.join(ROOT, "scripts", "deploy.js")], { RPC_URL, OUT_PATH: DEPLOYED_PATH });
  log.record({ en: "contracts deployed", ru: "контракты развёрнуты" }, deployOk ? { en: "ok", ru: "ок" } : { en: "FAILED", ru: "ПРОВАЛ" }, deployOk);
  if (!deployOk) return finish(results);

  log.step({ en: "start both x402 servers", ru: "запуск обоих x402-серверов" });
  spawnBg(process.execPath, [path.join(ROOT, "server", "x402_mock_server.js")], { HARDENED: "0", PORT: String(NAIVE_PORT) });
  spawnBg(process.execPath, [path.join(ROOT, "server", "x402_mock_server.js")], { HARDENED: "1", PORT: String(HARDENED_PORT) });
  await new Promise((r) => setTimeout(r, 1500));
  log.record(
    { en: "servers started", ru: "серверы запущены" },
    { en: `naive:${NAIVE_PORT} hardened:${HARDENED_PORT}`, ru: `naive:${NAIVE_PORT} hardened:${HARDENED_PORT}` }
  );

  log.step({ en: "start both AP2 mandate-processor servers", ru: "запуск обоих AP2-процессоров мандатов" });
  spawnBg(process.execPath, [path.join(ROOT, "server", "ap2_mock_processor.js")], { HARDENED: "0", PORT: String(AP2_NAIVE_PORT) });
  spawnBg(process.execPath, [path.join(ROOT, "server", "ap2_mock_processor.js")], { HARDENED: "1", PORT: String(AP2_HARDENED_PORT) });
  await new Promise((r) => setTimeout(r, 1500));
  log.record(
    { en: "AP2 servers started", ru: "AP2-серверы запущены" },
    { en: `naive:${AP2_NAIVE_PORT} hardened:${AP2_HARDENED_PORT}`, ru: `naive:${AP2_NAIVE_PORT} hardened:${AP2_HARDENED_PORT}` }
  );

  log.step({ en: "start both ACP/UCP merchant servers", ru: "запуск обоих ACP/UCP-серверов продавца" });
  spawnBg(process.execPath, [path.join(ROOT, "server", "acp_ucp_mock_merchant.js")], { HARDENED: "0", PORT: String(ACP_UCP_NAIVE_PORT) });
  spawnBg(process.execPath, [path.join(ROOT, "server", "acp_ucp_mock_merchant.js")], { HARDENED: "1", PORT: String(ACP_UCP_HARDENED_PORT) });
  await new Promise((r) => setTimeout(r, 1500));
  log.record(
    { en: "ACP/UCP servers started", ru: "ACP/UCP-серверы запущены" },
    { en: `naive:${ACP_UCP_NAIVE_PORT} hardened:${ACP_UCP_HARDENED_PORT}`, ru: `naive:${ACP_UCP_NAIVE_PORT} hardened:${ACP_UCP_HARDENED_PORT}` }
  );

  // attacks that deliberately flood past the hardened server's RATE_MAX
  // leave its ip-keyed window "open" for the next attack (see finding #3's
  // ordering note) -- cool down after these so the next attack's own
  // 200/402-specific assertions aren't misread as a 429 rate-limit false
  // negative. ten seconds matches RATE_WINDOW_MS in the server itself.
  const COOL_DOWN_AFTER = new Set(["attack:rate", "attack:replay", "attack:double-spend"]);

  for (const a of ATTACKS) {
    log.step({ en: `run ${a.id}`, ru: `запуск ${a.id}` });
    const extraEnv = a.id === "attack:rate-trickle" ? { DURATION_MS: "5000" } : {};
    const ok = runFg([path.join(ROOT, a.script)], {
      DEPLOYED_JSON_PATH: DEPLOYED_PATH,
      NAIVE_URL: `http://127.0.0.1:${NAIVE_PORT}/premium-data`,
      HARDENED_URL: `http://127.0.0.1:${HARDENED_PORT}/premium-data`,
      AP2_NAIVE_URL: `http://127.0.0.1:${AP2_NAIVE_PORT}/ap2/charge/merchant-a`,
      AP2_HARDENED_URL: `http://127.0.0.1:${AP2_HARDENED_PORT}/ap2/charge/merchant-a`,
      ACP_UCP_NAIVE_URL: `http://127.0.0.1:${ACP_UCP_NAIVE_PORT}`,
      ACP_UCP_HARDENED_URL: `http://127.0.0.1:${ACP_UCP_HARDENED_PORT}`,
      ...extraEnv,
    });
    results.push({ id: a.id, ok });
    log.record({ en: a.id, ru: a.id }, ok ? { en: "passed", ru: "пройдено" } : { en: "FAILED", ru: "ПРОВАЛ" }, ok);
    if (COOL_DOWN_AFTER.has(a.id)) {
      log.doing({ en: "cooling down the hardened server's rate limiter (10s)", ru: "ждём закрытия окна rate-limit на hardened-сервере (10с)" });
      await new Promise((r) => setTimeout(r, 10_000));
    }
  }

  return finish(results);
}

function finish(results) {
  cleanup();
  const allOk = log.summary();
  const failedAttacks = results.filter((r) => !r.ok).map((r) => r.id);
  if (failedAttacks.length) {
    log.error({ en: `attacks that did not match the expected result: ${failedAttacks.join(", ")}`, ru: `атаки, где результат разошёлся с ожидаемым: ${failedAttacks.join(", ")}` });
  }
  process.exitCode = allOk ? 0 : 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  cleanup();
  process.exitCode = 1;
});
