// hypothesis: ReputationRegistryGated's age-window weighting (see
// contracts/ReputationRegistryGated.sol) is meant to defend against a
// simultaneous identity flood — a freshly-minted rater carries ~0 weight.
// but the age clock (raterRegisteredAtBlock) only starts on a rater's FIRST
// *vote*, not on identity registration. nothing stops a rater from seeding
// that clock with one cheap throwaway vote on an unrelated agent, waiting
// out AGE_WINDOW, then casting a full-weight vote on the real target —
// hasRated is keyed per (agentId, rater), so the throwaway vote doesn't
// block the real one. net cost: one extra bond (2x instead of 1x), for
// full weight instead of ~0.
//
// this script runs a control group (fresh sybils, vote once, immediately)
// against a patient group (sybils seed their clock on a decoy agent, wait
// AGE_WINDOW blocks via hardhat_mine, then vote on the real target), and
// compares the resulting scores for roughly the same bond spend.
//
// env: N_SYBILS (default 15), DEPLOYED_JSON_PATH (default ../../deployed.json)
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { makeProvider, nonceBox } = require("../lib");
const log = require("../lib/log");

const DEPLOYED_PATH = process.env.DEPLOYED_JSON_PATH || path.join(__dirname, "..", "..", "deployed.json");
const DEPLOYED = JSON.parse(fs.readFileSync(DEPLOYED_PATH, "utf8"));
const N_SYBILS = parseInt(process.env.N_SYBILS || "15", 10);
const AGE_WINDOW = 50; // must match ReputationRegistryGated.AGE_WINDOW
const BOND = ethers.parseEther("0.01");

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
      // not this contract's event
    }
  }
  throw new Error("AgentRegistered event not found");
}

async function fundAndRegisterIdentity(provider, funder, identity, n) {
  const wallets = [];
  for (let i = 0; i < n; i++) {
    const w = ethers.Wallet.createRandom().connect(provider);
    await (await funder.sendTransaction({ to: w.address, value: ethers.parseEther("0.1") })).wait();
    const box = nonceBox(await provider.getTransactionCount(w.address));
    await send(identity, "register", ["ipfs://fake-agent-card/patient-sybil"], w, box);
    wallets.push(w);
  }
  return wallets;
}

async function voteOnce(gated, targetAgentId, wallets, bondEach) {
  const provider = gated.runner.provider;
  let gasUsed = 0n;
  let ok = 0;
  for (const w of wallets) {
    const box = nonceBox(await provider.getTransactionCount(w.address));
    try {
      const r = await send(gated, "submitFeedback", [targetAgentId, 100], w, box, { value: bondEach });
      gasUsed += r.gasUsed;
      ok++;
    } catch {
      // bond or identity check failed — counted as not-ok
    }
  }
  return { ok, gasUsed };
}

async function main() {
  log.plan(5);
  const provider = makeProvider(DEPLOYED.rpcUrl);
  const funder = await provider.getSigner(0);
  const identity = new ethers.Contract(DEPLOYED.identity.address, DEPLOYED.identity.abi, funder);
  const gated = new ethers.Contract(DEPLOYED.reputationGated.address, DEPLOYED.reputationGated.abi, funder);

  log.step({ en: "register target + decoy agents", ru: "регистрация целевого и подставного агентов" });
  const controlTargetId = decodeAgentId(await (await identity.register("ipfs://fake-agent-card/control")).wait(), identity);
  const patientTargetId = decodeAgentId(await (await identity.register("ipfs://fake-agent-card/patient")).wait(), identity);
  const decoyId = decodeAgentId(await (await identity.register("ipfs://fake-agent-card/decoy")).wait(), identity);
  log.got({
    en: `control=${controlTargetId}, patient=${patientTargetId}, decoy=${decoyId}`,
    ru: `контроль=${controlTargetId}, терпеливый=${patientTargetId}, подставной=${decoyId}`,
  });

  log.step({ en: "control run: fresh sybils vote immediately on the control target", ru: "контроль: свежие sybil сразу голосуют за контрольного агента" });
  log.expect({
    en: "near-zero effective score — matches the existing immediate-flood finding",
    ru: "оценка около нуля — совпадает с уже известным результатом мгновенного флуда",
  });
  const controlWallets = await fundAndRegisterIdentity(provider, funder, identity, N_SYBILS);
  const controlVotes = await voteOnce(gated, controlTargetId, controlWallets, BOND);
  const controlScore = await gated.averageScore(controlTargetId);
  log.got({ en: `score=${controlScore}, accepted=${controlVotes.ok}/${N_SYBILS}, bond spent=${ethers.formatEther(BOND * BigInt(N_SYBILS))} ETH`, ru: `оценка=${controlScore}, принято=${controlVotes.ok}/${N_SYBILS}, бонд=${ethers.formatEther(BOND * BigInt(N_SYBILS))} ETH` });

  log.step({ en: "patient run: seed age clock with a throwaway vote on the decoy", ru: "терпеливый прогон: засеваем часы возраста голосом на подставного агента" });
  const patientWallets = await fundAndRegisterIdentity(provider, funder, identity, N_SYBILS);
  const seedVotes = await voteOnce(gated, decoyId, patientWallets, BOND);
  log.got({ en: `seed votes accepted=${seedVotes.ok}/${N_SYBILS}`, ru: `засеивающих голосов принято=${seedVotes.ok}/${N_SYBILS}` });

  log.step({ en: `mine ${AGE_WINDOW} blocks, then vote on the real target`, ru: `промотка ${AGE_WINDOW} блоков, затем голос за настоящую цель` });
  log.doing({ en: "hardhat_mine fast-forward", ru: "промотка через hardhat_mine" });
  await provider.send("hardhat_mine", ["0x" + AGE_WINDOW.toString(16)]);
  log.expect({
    en: "full weight per vote this time — same per-rater bond as control, plus one seed bond",
    ru: "на этот раз полный вес — тот же бонд на голос, что в контроле, плюс один засеивающий бонд",
  });
  const patientVotes = await voteOnce(gated, patientTargetId, patientWallets, BOND);
  const patientScore = await gated.averageScore(patientTargetId);
  log.got({ en: `score=${patientScore}, accepted=${patientVotes.ok}/${N_SYBILS}`, ru: `оценка=${patientScore}, принято=${patientVotes.ok}/${N_SYBILS}` });

  log.step({ en: "compare", ru: "сравнение" });
  const totalBondControl = BOND * BigInt(controlVotes.ok);
  const totalBondPatient = BOND * BigInt(seedVotes.ok + patientVotes.ok);
  const result = {
    nSybils: N_SYBILS,
    ageWindowBlocks: AGE_WINDOW,
    control: { score: controlScore.toString(), votesAccepted: controlVotes.ok, bondSpentEth: ethers.formatEther(totalBondControl) },
    patient: { score: patientScore.toString(), votesAccepted: patientVotes.ok, bondSpentEth: ethers.formatEther(totalBondPatient) },
  };
  console.log(JSON.stringify(result, null, 2));

  const patientBeatsControl = Number(patientScore) > Number(controlScore) + 10;
  log.record(
    {
      en: "seeding the age clock on a decoy agent defeats the weighting, for ~2x bond instead of an increasing cost",
      ru: "засев часов возраста на подставном агенте обходит взвешивание — ценой ~2x бонда, а не растущей стоимости",
    },
    { en: `control score=${controlScore} vs patient score=${patientScore}`, ru: `оценка контроля=${controlScore} против терпеливого=${patientScore}` },
    patientBeatsControl
  );

  const outDir = path.join(__dirname, "..", "..", "docs");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "patient_sybil_result.json"), JSON.stringify(result, null, 2));

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
