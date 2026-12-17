// spins up a throwaway hardhat node + a fresh deploy for the test suite.
// a dedicated port (not 8545) so this never collides with a chain you
// already have running locally while you poke at the kit by hand.
const { spawn } = require("node:child_process");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { ethers } = require("ethers");

const ROOT = path.join(__dirname, "..", "..");
const PORT = parseInt(process.env.TEST_CHAIN_PORT || "8646", 10);
const RPC_URL = `http://127.0.0.1:${PORT}`;

function run(args, env) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env } });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (out += d));
    p.on("exit", (code) => (code === 0 ? resolve(out) : reject(new Error(`${args.join(" ")} exited ${code}\n${out}`))));
  });
}

async function startChain() {
  const chainProc = spawn("npx", ["hardhat", "node", "--port", String(PORT)], { cwd: ROOT, stdio: "ignore" });

  await run([path.join(ROOT, "scripts", "wait_for_chain.js")], { RPC_URL, WAIT_TIMEOUT_MS: "20000" });

  const outPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "redteam-test-")), "deployed.json");
  await run([path.join(ROOT, "scripts", "deploy.js")], { RPC_URL, OUT_PATH: outPath });
  const deployed = JSON.parse(fs.readFileSync(outPath, "utf8"));
  fs.rmSync(path.dirname(outPath), { recursive: true, force: true });

  const provider = new ethers.JsonRpcProvider(RPC_URL, undefined, { batchMaxCount: 1 });

  return {
    rpcUrl: RPC_URL,
    deployed,
    provider,
    stop() {
      chainProc.kill();
    },
  };
}

module.exports = { startChain };
