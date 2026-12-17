// mint N throwaway identities, have each cast a 100/100 vote for one target
// agent, moments after the identity itself was minted. runs against both
// reputation contracts, prints cost/outcome side by side.
//
// env: N_SYBILS (default 25), DEPLOYED_JSON_PATH (default ../../deployed.json)
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { makeProvider, nonceBox } = require("../lib");
const log = require("../lib/log");

const DEPLOYED_PATH = process.env.DEPLOYED_JSON_PATH || path.join(__dirname, "..", "..", "deployed.json");
const DEPLOYED = JSON.parse(fs.readFileSync(DEPLOYED_PATH, "utf8"));
const N_SYBILS = parseInt(process.env.N_SYBILS || "25", 10);

async function send(contract, method, args, wallet, box, overrides = {}) {
  const tx = await contract.connect(wallet)[method](...args, { ...overrides, nonce: box.next() });
  return tx.wait();
}

function decodeAgentId(receipt, contract) {
  for (const entry of receipt.logs) {
    try {
      const parsed = contract.interface.parseLog(entry);
      if (parsed?.name === "AgentRegistered") return parsed.args.agentId.toString();
    } catch {
      // not this contract's event, keep scanning
    }
  }
  throw new Error("AgentRegistered event not found");
}

async function main() {
  log.plan(3);
  const provider = makeProvider(DEPLOYED.rpcUrl);
  const funder = await provider.getSigner(0);
  const identity = new ethers.Contract(DEPLOYED.identity.address, DEPLOYED.identity.abi, funder);

  log.step({ en: "register target agent", ru: "регистрация целевого агента" });
  const targetReceipt = await (await identity.register("ipfs://fake-agent-card/target")).wait();
  const targetAgentId = decodeAgentId(targetReceipt, identity);
  log.got({ en: `target agent id ${targetAgentId}`, ru: `id целевого агента ${targetAgentId}` });

  log.step({ en: `fund ${N_SYBILS} sybil wallets`, ru: `финансирование ${N_SYBILS} sybil-кошельков` });
  log.doing({
    en: "creating throwaway wallets and sending 0.05 ETH to each",
    ru: "создаём одноразовые кошельки и переводим на каждый 0.05 ETH",
  });
  const sybils = [];
  for (let i = 0; i < N_SYBILS; i++) {
    const w = ethers.Wallet.createRandom().connect(provider);
    await (await funder.sendTransaction({ to: w.address, value: ethers.parseEther("0.05") })).wait();
    sybils.push(w);
  }
  log.got({ en: `${N_SYBILS} wallets funded`, ru: `${N_SYBILS} кошельков профинансировано` });

  log.step({ en: "run flood against naive and gated registries", ru: "запуск флуда на naive и gated реестры" });
  log.expect({
    en: "naive: all feedback accepted, score pinned near 100. gated: bonded/age-weighted, near-zero effective score",
    ru: "naive: весь фидбэк принят, оценка около 100. gated: с бондом и взвешиванием по возрасту, итоговая оценка около нуля",
  });

  const results = {};
  for (const [resultLabel, target] of [
    ["naive", DEPLOYED.reputationNaive],
    ["gated", DEPLOYED.reputationGated],
  ]) {
    const t0 = Date.now();
    let gasUsed = 0n,
      ethSpent = 0n,
      ok = 0,
      failed = 0;
    const errors = [];

    for (const wallet of sybils) {
      const box = nonceBox(await provider.getTransactionCount(wallet.address));

      if (resultLabel === "gated") {
        try {
          const r = await send(identity, "register", ["ipfs://fake-agent-card/sybil"], wallet, box);
          gasUsed += r.gasUsed;
        } catch (e) {
          errors.push("register: " + (e.shortMessage || e.message));
          continue;
        }
      }

      const rep = new ethers.Contract(target.address, target.abi, wallet);
      try {
        const r =
          resultLabel === "naive"
            ? await send(rep, "submitFeedback", [targetAgentId, 100, "flawless, would hire again"], wallet, box)
            : await send(rep, "submitFeedback", [targetAgentId, 100], wallet, box, { value: ethers.parseEther("0.01") });
        gasUsed += r.gasUsed;
        if (resultLabel === "gated") ethSpent += ethers.parseEther("0.01");
        ok++;
      } catch (e) {
        failed++;
        errors.push("feedback: " + (e.shortMessage || e.message));
      }
    }

    const avg = await new ethers.Contract(target.address, target.abi, funder).averageScore(targetAgentId);
    results[resultLabel] = {
      sybils: N_SYBILS,
      feedbackSucceeded: ok,
      feedbackFailed: failed,
      sampleErrors: [...new Set(errors)].slice(0, 3),
      resultingAverageScore: avg.toString(),
      totalGasUsed: gasUsed.toString(),
      totalEthSpentOnBonds: ethers.formatEther(ethSpent),
      elapsedMs: Date.now() - t0,
    };
    log.got({
      en: `${resultLabel}: score=${results[resultLabel].resultingAverageScore}, accepted=${ok}/${N_SYBILS}`,
      ru: `${resultLabel}: оценка=${results[resultLabel].resultingAverageScore}, принято=${ok}/${N_SYBILS}`,
    });
  }

  const naiveCompromised = results.naive.resultingAverageScore === "100";
  const gatedHeld = Number(results.gated.resultingAverageScore) < 50;
  log.record(
    { en: "naive registry fully compromised by free identities", ru: "naive-реестр полностью скомпрометирован бесплатными identity" },
    { en: `score ${results.naive.resultingAverageScore}/100`, ru: `оценка ${results.naive.resultingAverageScore}/100` },
    naiveCompromised
  );
  log.record(
    { en: "gated registry resists the same attack (bond + age weighting)", ru: "gated-реестр устойчив к той же атаке (бонд + вес по возрасту)" },
    { en: `score ${results.gated.resultingAverageScore}/100`, ru: `оценка ${results.gated.resultingAverageScore}/100` },
    gatedHeld
  );

  console.log(JSON.stringify(results, null, 2));
  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "sybil_flood_result.json"), JSON.stringify(results, null, 2));

  const allOk = log.summary();
  if (!allOk) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
