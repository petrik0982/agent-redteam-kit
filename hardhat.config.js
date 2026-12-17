// only used for `hardhat node` (the in-memory chain). compilation and
// deployment are handled by scripts/compile.js + scripts/deploy.js directly —
// see README for why.
module.exports = {
  solidity: "0.8.24",
  networks: {
    localhost: { url: "http://127.0.0.1:8545" },
  },
};
