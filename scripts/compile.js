// solc-js compile, no external binary fetch (hardhat's own downloader hits
// binaries.soliditylang.org, which a sandboxed/offline CI will not reach).
// emits flat {abi, bytecode} json under artifacts-custom/.
const fs = require("fs");
const path = require("path");
const solc = require("solc");

const CONTRACTS_DIR = path.join(__dirname, "..", "contracts");
const OUT_DIR = path.join(__dirname, "..", "artifacts-custom");
const NODE_MODULES = path.join(__dirname, "..", "node_modules");

function findImports(importPath) {
  for (const p of [path.join(NODE_MODULES, importPath), path.join(CONTRACTS_DIR, importPath)]) {
    if (fs.existsSync(p)) return { contents: fs.readFileSync(p, "utf8") };
  }
  return { error: "not found: " + importPath };
}

function main() {
  const sources = {};
  for (const f of fs.readdirSync(CONTRACTS_DIR).filter((f) => f.endsWith(".sol"))) {
    sources[f] = { content: fs.readFileSync(path.join(CONTRACTS_DIR, f), "utf8") };
  }

  const input = {
    language: "Solidity",
    sources,
    settings: {
      evmVersion: "cancun",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input), { import: findImports }));

  const errors = (output.errors || []).filter((e) => e.severity === "error");
  if (errors.length) {
    errors.forEach((e) => console.error(e.formattedMessage));
    process.exit(1);
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });
  for (const file of Object.keys(output.contracts)) {
    for (const name of Object.keys(output.contracts[file])) {
      const c = output.contracts[file][name];
      fs.writeFileSync(
        path.join(OUT_DIR, name + ".json"),
        JSON.stringify({ contractName: name, abi: c.abi, bytecode: "0x" + c.evm.bytecode.object }, null, 2)
      );
      console.log("compiled:", name);
    }
  }
}

main();
