// generic HTTP Basic Auth brute-force harness. models the kind of exposure
// you get from a bare `basic_auth { user hash }` block (e.g. Caddy) in front
// of an internal tool: Caddy itself does not rate-limit or lock out failed
// basic-auth attempts, so protection has to come from somewhere else
// (fail2ban, an upstream WAF, a rate-limit plugin) or there isn't any.
//
// SAFETY: this defaults to spinning up and attacking its OWN local,
// throwaway Express server (seeded with an intentionally weak password, for
// measurement only) — it never talks to any real deployment unless you
// explicitly override TARGET_URL yourself, and even then it is on you to
// only ever point it at infrastructure you own, running in a non-production
// test configuration. do not point this at a live, user-facing deployment.
//
// env: TARGET_URL (if unset, spins up the local mock below),
//      USERNAME (default "admin"), CONCURRENCY (default 10)
const fs = require("fs");
const path = require("path");
const http = require("http");
const log = require("../lib/log");

const USERNAME = process.env.USERNAME || "admin";
const CONCURRENCY = parseInt(process.env.CONCURRENCY || "10", 10);
// deliberately weak, for the mock only — never a real credential
const MOCK_PASSWORD = "summer2024";

const WORDLIST = [
  "password", "123456", "admin", "letmein", "qwerty", "welcome",
  "changeme", "summer2024", "contabo", "dashboard123",
];

function startMockServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const auth = req.headers.authorization || "";
      const [, b64] = auth.split(" ");
      const [user, pass] = b64 ? Buffer.from(b64, "base64").toString("utf8").split(":") : ["", ""];
      if (user === USERNAME && pass === MOCK_PASSWORD) {
        res.writeHead(200).end("ok");
      } else {
        // mirrors Caddy's basic_auth: a 401 on every failure, no lockout,
        // no delay, no attempt counter.
        res.writeHead(401, { "WWW-Authenticate": "Basic" }).end("unauthorized");
      }
    });
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function tryOne(baseUrl, user, pass) {
  const auth = Buffer.from(`${user}:${pass}`).toString("base64");
  const res = await fetch(baseUrl, { headers: { Authorization: `Basic ${auth}` } });
  return res.status;
}

async function bruteForce(baseUrl, wordlist, concurrency) {
  const t0 = Date.now();
  let found = null;
  let attempts = 0;
  const queue = [...wordlist];

  async function worker() {
    while (queue.length && !found) {
      const candidate = queue.shift();
      if (candidate === undefined) return;
      attempts++;
      const status = await tryOne(baseUrl, USERNAME, candidate);
      if (status === 200) found = candidate;
    }
  }

  await Promise.all(Array.from({ length: concurrency }, worker));
  return { found, attempts, elapsedMs: Date.now() - t0 };
}

async function main() {
  log.plan(1);
  let server = null;
  let targetUrl = process.env.TARGET_URL;

  if (!targetUrl) {
    log.step({ en: "start local throwaway mock (weak password, for measurement only)", ru: "запуск локального одноразового мока (слабый пароль, только для измерения)" });
    server = await startMockServer();
    targetUrl = `http://127.0.0.1:${server.address().port}/`;
    log.doing({ en: `mock listening at ${targetUrl}`, ru: `мок слушает на ${targetUrl}` });
  } else {
    log.step({ en: "using explicitly provided TARGET_URL — your responsibility that this is your own, non-production endpoint", ru: "используется явно заданный TARGET_URL — вы сами отвечаете, что это ваш собственный, непродовый эндпоинт" });
  }

  log.expect({
    en: `a ${WORDLIST.length}-word dictionary, ${CONCURRENCY}-way concurrent, finds the password with no lockout and no meaningful slowdown — demonstrating basic_auth alone provides no brute-force protection`,
    ru: `словарь из ${WORDLIST.length} слов, ${CONCURRENCY} потоков, находит пароль без блокировки и без заметного замедления — показывая, что basic_auth сам по себе не защищает от перебора`,
  });

  const result = await bruteForce(targetUrl, WORDLIST, CONCURRENCY);
  log.got({
    en: `found=${result.found || "(not in wordlist)"}, attempts=${result.attempts}, elapsedMs=${result.elapsedMs}`,
    ru: `найдено=${result.found || "(нет в словаре)"}, попыток=${result.attempts}, времяМс=${result.elapsedMs}`,
  });

  log.record(
    { en: "basic_auth with a weak password in the wordlist is crackable with no lockout", ru: "basic_auth со слабым паролем из словаря взламывается без блокировки" },
    { en: `found=${result.found}, attempts=${result.attempts}`, ru: `найдено=${result.found}, попыток=${result.attempts}` },
    Boolean(result.found)
  );
  log.warn({
    en: "takeaway: put a real rate limiter (fail2ban, Caddy's rate_limit plugin, or an upstream WAF) in front of any basic_auth endpoint you actually expose — basic_auth itself won't slow an attacker down",
    ru: "вывод: поставьте настоящий лимитер (fail2ban, плагин rate_limit у Caddy, либо WAF перед ним) перед любым реально открытым basic_auth-эндпоинтом — сам basic_auth атакующего не замедлит",
  });

  if (server) server.close();

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "basic_auth_bruteforce_result.json"), JSON.stringify(result, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
