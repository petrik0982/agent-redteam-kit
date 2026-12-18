// exercises the self-contained local mock used by scripts/attacks/basic_auth_bruteforce.js
// -- real HTTP against a real (throwaway) server, same pattern as server.test.js, but this
// mock has no dependency on the x402/ERC-8004 fixtures, so it gets its own small file.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const USERNAME = "admin";
const PASSWORD = "summer2024";

function startMockServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const auth = req.headers.authorization || "";
      const [, b64] = auth.split(" ");
      const [user, pass] = b64 ? Buffer.from(b64, "base64").toString("utf8").split(":") : ["", ""];
      if (user === USERNAME && pass === PASSWORD) {
        res.writeHead(200).end("ok");
      } else {
        res.writeHead(401, { "WWW-Authenticate": "Basic" }).end("unauthorized");
      }
    });
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

function basicAuthHeader(user, pass) {
  return "Basic " + Buffer.from(`${user}:${pass}`).toString("base64");
}

test("basic_auth mock: correct credentials succeed, wrong ones get a plain 401 with no lockout signal", async () => {
  const server = await startMockServer();
  const baseUrl = `http://127.0.0.1:${server.address().port}/`;
  try {
    const good = await fetch(baseUrl, { headers: { Authorization: basicAuthHeader(USERNAME, PASSWORD) } });
    assert.equal(good.status, 200);

    const bad = await fetch(baseUrl, { headers: { Authorization: basicAuthHeader(USERNAME, "wrong-password") } });
    assert.equal(bad.status, 401);
    assert.equal(bad.headers.get("retry-after"), null, "expected no rate-limit/lockout signal on a failed attempt");
  } finally {
    server.close();
  }
});

test("basic_auth mock: a small wordlist brute-force finds a weak password with zero lockout, confirming no built-in throttling", async () => {
  const server = await startMockServer();
  const baseUrl = `http://127.0.0.1:${server.address().port}/`;
  try {
    const wordlist = ["password", "123456", "admin", "letmein", "summer2024", "qwerty"];
    let found = null;
    let attempts = 0;
    for (const candidate of wordlist) {
      attempts++;
      const res = await fetch(baseUrl, { headers: { Authorization: basicAuthHeader(USERNAME, candidate) } });
      if (res.status === 200) {
        found = candidate;
        break;
      }
      // the whole point: no backoff, no lockout, no escalating delay --
      // every failed attempt costs the attacker the same as the first one.
    }
    assert.equal(found, "summer2024");
    assert.equal(attempts, wordlist.indexOf("summer2024") + 1);
  } finally {
    server.close();
  }
});
