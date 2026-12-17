// ethers v6's JsonRpcProvider batches same-tick requests by default; combined
// with its automatic nonce lookup this produces "nonce has already been used"
// when one wallet fires several txs back to back. disable batching, track
// nonces ourselves.
const { ethers } = require("ethers");

function makeProvider(url) {
  return new ethers.JsonRpcProvider(url, undefined, { batchMaxCount: 1 });
}

function nonceBox(start) {
  let n = start;
  return { next: () => n++ };
}

module.exports = { makeProvider, nonceBox };
