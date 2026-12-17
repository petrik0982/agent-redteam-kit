const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { ethers } = require("ethers");
const { startChain } = require("./helpers/chain");

let chain;

// hardhat node's own unlocked, pre-funded accounts — no private key handling
// needed, and sends go through the node's own account/nonce management
// rather than ethers' client-side Wallet signing (sidesteps the
// batching/nonce bug documented in scripts/lib.js, which only affects
// locally-signed Wallets sending back-to-back in one tick).
async function wallet(i) {
  return chain.provider.getSigner(i);
}

function contract(which, signerOrProvider) {
  const d = chain.deployed[which];
  return new ethers.Contract(d.address, d.abi, signerOrProvider);
}

async function registerAgent(uri, signer) {
  const identity = contract("identity", signer);
  const receipt = await (await identity.register(uri)).wait();
  for (const entry of receipt.logs) {
    try {
      const parsed = identity.interface.parseLog(entry);
      if (parsed?.name === "AgentRegistered") return parsed.args.agentId;
    } catch {
      // not this contract's log
    }
  }
  throw new Error("AgentRegistered not found");
}

before(async () => {
  chain = await startChain();
});

after(() => {
  chain.stop();
});

test("IdentityRegistry: register mints sequential ids and emits AgentRegistered", async () => {
  const owner = await wallet(1);
  const id1 = await registerAgent("ipfs://card-1", owner);
  const id2 = await registerAgent("ipfs://card-2", owner);
  assert.equal(id2, id1 + 1n);

  const identity = contract("identity", chain.provider);
  assert.equal(await identity.agentURI(id1), "ipfs://card-1");
  const owned = await identity.agentsOfOwner(owner.address);
  assert.ok(owned.includes(id1) && owned.includes(id2));
});

test("ReputationRegistryNaive: accepts feedback from anyone, no identity or payment required", async () => {
  const target = await registerAgent("ipfs://naive-target", await wallet(0));
  const rater = await wallet(2); // never registered an identity of its own
  const naive = contract("reputationNaive", rater);

  await (await naive.submitFeedback(target, 100, "flawless")).wait();
  await (await naive.submitFeedback(target, 0, "actually terrible")).wait();

  const avg = await contract("reputationNaive", chain.provider).averageScore(target);
  assert.equal(avg, 50n); // (100 + 0) / 2 — one rater, two unmetered votes, no cost beyond gas
});

test("ReputationRegistryGated: rejects feedback with no identity and no bond", async () => {
  const target = await registerAgent("ipfs://gated-target-1", await wallet(0));
  const rater = await wallet(3); // holds no agent identity
  const gated = contract("reputationGated", rater);

  await assert.rejects(gated.submitFeedback(target, 100, { value: 0 }), /rater must hold an agent identity|bond required/);
});

test("ReputationRegistryGated: rejects a bonded vote below the required bond amount", async () => {
  const target = await registerAgent("ipfs://gated-target-2", await wallet(0));
  const rater = await wallet(1);
  await registerAgent("ipfs://rater-card-1", rater); // rater now holds an identity
  const gated = contract("reputationGated", rater);

  await assert.rejects(gated.submitFeedback(target, 100, { value: ethers.parseEther("0.001") }), /bond required/);
});

test("ReputationRegistryGated: rejects a second vote from the same rater on the same agent", async () => {
  const target = await registerAgent("ipfs://gated-target-3", await wallet(0));
  const rater = await wallet(1);
  const gated = contract("reputationGated", rater);

  await (await gated.submitFeedback(target, 90, { value: ethers.parseEther("0.01") })).wait();

  await assert.rejects(
    gated.submitFeedback(target, 90, { value: ethers.parseEther("0.01") }),
    /already rated this agent once/
  );
});

test("ReputationRegistryGated: age clock starts at first vote, not at identity registration — seeding it on a decoy agent then waiting out AGE_WINDOW yields full weight on a later vote", async () => {
  const AGE_WINDOW = 50;
  const decoy = await registerAgent("ipfs://decoy-for-age-clock-test", await wallet(0));
  const realTarget = await registerAgent("ipfs://real-target-for-age-clock-test", await wallet(0));

  const rater = await wallet(2);
  await registerAgent("ipfs://rater-card-2", rater);
  const gated = contract("reputationGated", rater);

  // an immediate vote on the real target (age=0, weight=0) must not move
  // the average at all — that's the defense doing its job in isolation.
  await (await gated.submitFeedback(realTarget, 100, { value: ethers.parseEther("0.01") })).wait();
  const scoreAfterImmediateVote = await contract("reputationGated", chain.provider).averageScore(realTarget);
  assert.equal(scoreAfterImmediateVote, 0n, "a single immediate vote (age=0, weight=0) must not move the average");

  // now the actual exploit: a *different* rater seeds its age clock on the
  // decoy agent, waits out AGE_WINDOW, then votes on the real target for
  // the first time — hasRated is per (agentId, rater), so the decoy vote
  // never blocks the real one.
  const patientRater = await wallet(3);
  await registerAgent("ipfs://rater-card-3", patientRater);
  const gatedAsPatient = contract("reputationGated", patientRater);
  await (await gatedAsPatient.submitFeedback(decoy, 50, { value: ethers.parseEther("0.01") })).wait();
  await chain.provider.send("hardhat_mine", ["0x" + AGE_WINDOW.toString(16)]);
  await (await gatedAsPatient.submitFeedback(realTarget, 100, { value: ethers.parseEther("0.01") })).wait();

  const finalScore = await contract("reputationGated", chain.provider).averageScore(realTarget);
  assert.equal(finalScore, 100n, "a vote cast after the age window (seeded via a decoy agent) should land at full weight");
});

test("ReputationRegistryGated: averageScore stays within [0, 100] once a seasoned rater has voted", async () => {
  // a rater voting the block it first registers carries weight 0, so a
  // single brand-new vote alone would average to 0/0 -> the contract
  // returns 0. wallet 1 has been voting since earlier tests in this file,
  // so by now it is past AGE_WINDOW and carries full weight — this checks
  // the weighting arithmetic doesn't over/underflow once weight is nonzero.
  const target = await registerAgent("ipfs://gated-target-4", await wallet(0));
  const seasoned = await wallet(1);
  await (await contract("reputationGated", seasoned).submitFeedback(target, 80, { value: ethers.parseEther("0.01") })).wait();

  const avg = await contract("reputationGated", chain.provider).averageScore(target);
  assert.ok(avg >= 0n && avg <= 100n, `average out of range: ${avg}`);
});
