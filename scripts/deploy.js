// deploys IdentityRegistry + both reputation registries, writes
// deployed.json (addr + abi) for the server/attack scripts to pick up.
// RPC_URL / PRIVATE_KEY / OUT_PATH all override via env — same script
// works against the local chain and a real testnet.
const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const log = require("./lib/log");

const ARTIFACTS_DIR = path.join(__dirname, "..", "artifacts-custom");
const RPC_URL = process.env.RPC_URL || "http://127.0.0.1:8545";
const OUT_PATH = process.env.OUT_PATH || path.join(__dirname, "..", "deployed.json");

const load = (name) => JSON.parse(fs.readFileSync(path.join(ARTIFACTS_DIR, name + ".json"), "utf8"));

async function deployOne(label, factory, args) {
  log.doing({ en: `deploying ${label}`, ru: `разворачиваем ${label}` });
  log.expect({ en: "transaction mined, contract address returned", ru: "транзакция подтверждена, получаем адрес контракта" });
  const contract = await factory.deploy(...args);
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  log.got({ en: `${label} at ${address}`, ru: `${label} по адресу ${address}` });
  return { contract, address };
}

async function main() {
  log.plan(4);

  log.step({ en: "connect to chain", ru: "подключение к сети" });
  log.doing({ en: `RPC endpoint ${RPC_URL}`, ru: `RPC-адрес ${RPC_URL}` });
  const provider = new ethers.JsonRpcProvider(RPC_URL, undefined, { batchMaxCount: 1 });
  const deployer = process.env.PRIVATE_KEY
    ? new ethers.Wallet(process.env.PRIVATE_KEY, provider)
    : await provider.getSigner(0);
  const deployerAddr = await deployer.getAddress();
  log.got({ en: `signer ${deployerAddr}`, ru: `подписант ${deployerAddr}` });
  log.record(
    { en: "chain reachable, signer resolved", ru: "сеть доступна, подписант определён" },
    { en: deployerAddr, ru: deployerAddr }
  );

  log.step({ en: "deploy IdentityRegistry", ru: "разворачивание IdentityRegistry" });
  const identityArt = load("IdentityRegistry");
  const { contract: identity, address: identityAddr } = await deployOne(
    "IdentityRegistry",
    new ethers.ContractFactory(identityArt.abi, identityArt.bytecode, deployer),
    []
  );
  log.record({ en: "IdentityRegistry deployed", ru: "IdentityRegistry развёрнут" }, identityAddr);

  log.step({ en: "deploy reputation registries", ru: "разворачивание реестров репутации" });
  const naiveArt = load("ReputationRegistryNaive");
  const { contract: naive, address: naiveAddr } = await deployOne(
    "ReputationRegistryNaive",
    new ethers.ContractFactory(naiveArt.abi, naiveArt.bytecode, deployer),
    [identityAddr]
  );
  const gatedArt = load("ReputationRegistryGated");
  const { contract: gated, address: gatedAddr } = await deployOne(
    "ReputationRegistryGated",
    new ethers.ContractFactory(gatedArt.abi, gatedArt.bytecode, deployer),
    [identityAddr]
  );
  log.record(
    { en: "both reputation registries deployed", ru: "оба реестра репутации развёрнуты" },
    { en: `naive=${naiveAddr} gated=${gatedAddr}`, ru: `naive=${naiveAddr} gated=${gatedAddr}` }
  );

  log.step({ en: "write deployed.json", ru: "запись deployed.json" });
  log.expect({ en: `file written to ${OUT_PATH}`, ru: `файл записан в ${OUT_PATH}` });
  fs.writeFileSync(
    OUT_PATH,
    JSON.stringify(
      {
        rpcUrl: RPC_URL,
        identity: { address: identityAddr, abi: identityArt.abi },
        reputationNaive: { address: naiveAddr, abi: naiveArt.abi },
        reputationGated: { address: gatedAddr, abi: gatedArt.abi },
      },
      null,
      2
    )
  );
  log.got({ en: "written", ru: "записано" });
  log.record({ en: "deployed.json written", ru: "deployed.json записан" }, OUT_PATH);

  const ok = log.summary();
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  log.error(e.stack || String(e));
  log.summary();
  process.exitCode = 1;
});
