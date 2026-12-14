/**
 * receipts test — run with: npm run test:receipts
 * Asserts: deterministic receipt hashing, Merkle inclusion for every leaf,
 * tamper-evidence, and the transparent scoring formula.
 */
import assert from "node:assert/strict";
import type { Hex } from "viem";
import {
  ComplianceMerkleTree,
  computeAgentScore,
  hashComplianceReceipt,
  verifyInclusion,
  type ComplianceReceipt,
} from "../src/receipts";

const base: ComplianceReceipt = {
  policyId: "1",
  owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  agent: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
  targetContract: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
  functionSelector: "0xa9059cbb",
  valueWei: "100000000000000000",
  nonce: "1",
  intentHash: ("0x" + "11".repeat(32)) as Hex,
  registry: "0x5FbDB2315678afecb367f032d93f642f64180aa3",
  chainId: 84532,
  executedTxHash: ("0x" + "22".repeat(32)) as Hex,
  blockNumber: "100",
  timestamp: 1700000000,
  valid: true,
};

const receipts = [0, 1, 2, 3, 4].map((i) => ({
  ...base,
  nonce: String(i + 1),
  executedTxHash: ("0x" + String(i).padStart(2, "0").repeat(32)) as ComplianceReceipt["executedTxHash"],
}));

// Deterministic hashing
assert.equal(hashComplianceReceipt(receipts[0]!), hashComplianceReceipt({ ...receipts[0]! }));
assert.notEqual(hashComplianceReceipt(receipts[0]!), hashComplianceReceipt(receipts[1]!));

// Merkle inclusion for every leaf (odd count exercises leaf duplication)
const tree = new ComplianceMerkleTree(receipts);
for (let i = 0; i < receipts.length; i++) {
  assert.ok(verifyInclusion(tree.leaves[i]!, tree.getProof(i), tree.root), `leaf ${i} must verify`);
}

// Tamper-evidence: changing any field breaks the leaf → inclusion fails
const tampered = { ...receipts[0]!, valueWei: "999999999999999999" };
assert.ok(!verifyInclusion(hashComplianceReceipt(tampered), tree.getProof(0), tree.root));

// Scoring: volume + diversity + value; invalid receipt caps at 49
const good = computeAgentScore(receipts);
assert.equal(good.receiptCount, 5);
assert.equal(good.distinctTargets, 1);
assert.equal(good.invalidCount, 0);
assert.equal(good.score, 45); // 5 receipts×5 + 1 target×10 + 0.5 ETH total (≥0.1 ETH tier) → 10
const capped = computeAgentScore([...receipts, { ...base, nonce: "99", valid: false }]);
assert.equal(capped.invalidCount, 1);
assert.ok(capped.score <= 49, `score with violation must cap at 49, got ${capped.score}`);

console.log("receipts OK — root:", tree.root, "| score:", good.score, "| capped:", capped.score);
