// poll RPC_URL until eth_blockNumber answers, then exit 0. used by the
// deploy container so it doesn't race the chain container's boot.
const { ethers } = require("ethers");
const log = require("./lib/log");

const RPC_URL = process.env.RPC_URL || "http://127.0.0.1:8545";
const TIMEOUT_MS = parseInt(process.env.WAIT_TIMEOUT_MS || "60000", 10);

async function main() {
  log.plan(1);
  log.step({ en: "wait for chain RPC", ru: "ожидание RPC сети" });
  log.doing({ en: `polling ${RPC_URL}`, ru: `опрашиваем ${RPC_URL}` });
  log.expect({ en: `a response within ${TIMEOUT_MS}ms`, ru: `ответ в течение ${TIMEOUT_MS}мс` });

  const provider = new ethers.JsonRpcProvider(RPC_URL, undefined, { batchMaxCount: 1 });
  const t0 = Date.now();
  while (Date.now() - t0 < TIMEOUT_MS) {
    try {
      const block = await provider.getBlockNumber();
      log.got({ en: `chain up, block ${block}`, ru: `сеть доступна, блок ${block}` });
      log.record({ en: "chain reachable", ru: "сеть доступна" }, `${RPC_URL} (${Date.now() - t0}ms)`);
      const ok = log.summary();
      if (!ok) process.exitCode = 1;
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  log.record(
    { en: "chain reachable", ru: "сеть доступна" },
    { en: "FAILED — timed out", ru: "ПРОВАЛ — истекло время ожидания" },
    false
  );
  log.summary();
  throw new Error(`chain did not come up within ${TIMEOUT_MS}ms: ${RPC_URL}`);
}

main().catch((e) => {
  log.error(e.message || String(e));
  process.exit(1);
});
