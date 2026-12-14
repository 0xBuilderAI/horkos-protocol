/**
 * receipts test — run with: npm run test:receipts
 * Asserts: deterministic v1/v2 receipt hashing (v1 hash pinned to a golden
 * value so Phase-2 receipts stay verifiable), Merkle inclusion for every
 * leaf, tamper-evidence, swap calldata decoding for all four selectors
 * (+ malformed/non-swap), and the transparent scoring formula.
 */
import assert from "node:assert/strict";
import { encodeFunctionData, encodePacked, getAddress, keccak256, type Address, type Hex } from "viem";
import {
  ComplianceMerkleTree,
  computeAgentScore,
  decodeSwapCalldata,
  hashComplianceReceipt,
  hashComplianceReceiptV2,
  SWAP_SELECTORS,
  verifyInclusion,
  ZERO_ADDRESS,
  type ComplianceReceipt,
  type ComplianceReceiptV1,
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
  tokenIn: ZERO_ADDRESS,
  tokenAmount: "0",
  tokenOut: ZERO_ADDRESS,
  valid: true,
};

const receipts = [0, 1, 2, 3, 4].map((i) => ({
  ...base,
  nonce: String(i + 1),
  executedTxHash: ("0x" + String(i).padStart(2, "0").repeat(32)) as ComplianceReceipt["executedTxHash"],
}));

// --- v1 compatibility: golden hash computed with the Phase-2 encoder ---
const v1Fixture: ComplianceReceiptV1 = {
  policyId: base.policyId,
  owner: base.owner,
  agent: base.agent,
  targetContract: base.targetContract,
  functionSelector: base.functionSelector,
  valueWei: base.valueWei,
  nonce: base.nonce,
  intentHash: base.intentHash,
  registry: base.registry,
  chainId: base.chainId,
  executedTxHash: base.executedTxHash,
  blockNumber: base.blockNumber,
  timestamp: base.timestamp,
  valid: base.valid,
};
assert.equal(
  hashComplianceReceipt(v1Fixture),
  "0xfa34095e1c831b83d4e0cd8f796fc8906dd7e9edf90e7ce01323e03ba799a639",
  "v1 hash must be unchanged (Phase-2 receipts remain verifiable)",
);

// --- v2 hashing: determinism, token-field sensitivity, canonical order ---
const v2Receipt: ComplianceReceipt = {
  ...base,
  tokenIn: "0x1111111111111111111111111111111111111111",
  tokenAmount: "2500000",
  tokenOut: "0x2222222222222222222222222222222222222222",
};
assert.equal(hashComplianceReceiptV2(v2Receipt), hashComplianceReceiptV2({ ...v2Receipt }));
assert.notEqual(hashComplianceReceiptV2(v2Receipt), hashComplianceReceipt(v1Fixture));
assert.notEqual(
  hashComplianceReceiptV2(v2Receipt),
  hashComplianceReceiptV2({ ...v2Receipt, tokenAmount: "2500001" }),
  "tokenAmount tamper must change the v2 leaf",
);
assert.notEqual(
  hashComplianceReceiptV2(v2Receipt),
  hashComplianceReceiptV2({ ...v2Receipt, tokenOut: "0x3333333333333333333333333333333333333333" }),
);
// Independently recompute the v2 encoding (v1 fields, tokens before `valid`).
const expectedV2 = keccak256(
  encodePacked(
    [
      "uint256", "address", "address", "address", "bytes4", "uint256",
      "uint256", "bytes32", "address", "uint256", "bytes32", "uint256",
      "uint256", "address", "uint256", "address", "bool",
    ],
    [
      BigInt(v2Receipt.policyId), getAddress(v2Receipt.owner), getAddress(v2Receipt.agent),
      getAddress(v2Receipt.targetContract), v2Receipt.functionSelector, BigInt(v2Receipt.valueWei),
      BigInt(v2Receipt.nonce), v2Receipt.intentHash, getAddress(v2Receipt.registry),
      BigInt(v2Receipt.chainId), v2Receipt.executedTxHash, BigInt(v2Receipt.blockNumber),
      BigInt(v2Receipt.timestamp), getAddress(v2Receipt.tokenIn), BigInt(v2Receipt.tokenAmount),
      getAddress(v2Receipt.tokenOut), v2Receipt.valid,
    ],
  ),
);
assert.equal(hashComplianceReceiptV2(v2Receipt), expectedV2);

// Deterministic hashing (v2 default)
assert.equal(hashComplianceReceiptV2(receipts[0]!), hashComplianceReceiptV2({ ...receipts[0]! }));
assert.notEqual(hashComplianceReceiptV2(receipts[0]!), hashComplianceReceiptV2(receipts[1]!));

// Merkle inclusion for every leaf (odd count exercises leaf duplication)
const tree = new ComplianceMerkleTree(receipts);
for (let i = 0; i < receipts.length; i++) {
  assert.ok(verifyInclusion(tree.leaves[i]!, tree.getProof(i), tree.root), `leaf ${i} must verify`);
}

// v1 tree still buildable via explicit hash function
const v1Tree = new ComplianceMerkleTree([v1Fixture], hashComplianceReceipt);
assert.equal(v1Tree.root, hashComplianceReceipt(v1Fixture));
// A v1-shaped receipt under the default (v2) hash must fail closed, not hash garbage.
assert.throws(() => new ComplianceMerkleTree([v1Fixture]), /v2|tokenIn/);
// Mixed shapes must never enter one tree.
assert.throws(
  () => new ComplianceMerkleTree([base, v1Fixture] as ComplianceReceipt[], hashComplianceReceiptV2),
  /mixed|tokenIn/,
);

// Tamper-evidence: changing any field breaks the leaf → inclusion fails
const tampered = { ...receipts[0]!, valueWei: "999999999999999999" };
assert.ok(!verifyInclusion(hashComplianceReceiptV2(tampered), tree.getProof(0), tree.root));

// Scoring: volume + diversity + value; invalid receipt caps at 49 (v2 fields ignored)
const good = computeAgentScore(receipts);
assert.equal(good.receiptCount, 5);
assert.equal(good.distinctTargets, 1);
assert.equal(good.invalidCount, 0);
assert.equal(good.score, 45); // 5 receipts×5 + 1 target×10 + 0.5 ETH total (≥0.1 ETH tier) → 10
const capped = computeAgentScore([...receipts, { ...base, nonce: "99", valid: false }]);
assert.equal(capped.invalidCount, 1);
assert.ok(capped.score <= 49, `score with violation must cap at 49, got ${capped.score}`);
// v1 receipts still score
assert.equal(computeAgentScore([v1Fixture]).receiptCount, 1);

// ---------------------------------------------------------------------------
// decodeSwapCalldata — vectors built against a V2-router ABI in-test
// ---------------------------------------------------------------------------
const routerAbi = [
  {
    type: "function", name: "swapExactTokensForTokens", stateMutability: "nonpayable",
    inputs: [
      { name: "amountIn", type: "uint256" }, { name: "amountOutMin", type: "uint256" },
      { name: "path", type: "address[]" }, { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [{ name: "amounts", type: "uint256[]" }],
  },
  {
    type: "function", name: "swapExactTokensForTokensSupportingFeeOnTransferTokens", stateMutability: "nonpayable",
    inputs: [
      { name: "amountIn", type: "uint256" }, { name: "amountOutMin", type: "uint256" },
      { name: "path", type: "address[]" }, { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [],
  },
  {
    type: "function", name: "swapExactETHForTokens", stateMutability: "payable",
    inputs: [
      { name: "amountOutMin", type: "uint256" }, { name: "path", type: "address[]" },
      { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [{ name: "amounts", type: "uint256[]" }],
  },
  {
    type: "function", name: "swapExactTokensForETH", stateMutability: "nonpayable",
    inputs: [
      { name: "amountIn", type: "uint256" }, { name: "amountOutMin", type: "uint256" },
      { name: "path", type: "address[]" }, { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [{ name: "amounts", type: "uint256[]" }],
  },
] as const;

const TOK_A: Address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"; // USDC-like
const TOK_B: Address = "0x4200000000000000000000000000000000000006"; // WETH-like
const TOK_C: Address = "0x1111111111111111111111111111111111111111";
const OWNER: Address = base.owner;
const deadline = 2000000000n;

assert.equal(SWAP_SELECTORS.swapExactTokensForTokens, "0x38ed1739");
assert.equal(SWAP_SELECTORS.swapExactTokensForTokensSupportingFeeOnTransferTokens, "0x5c11d795");
assert.equal(SWAP_SELECTORS.swapExactETHForTokens, "0x7ff36ab5");
assert.equal(SWAP_SELECTORS.swapExactTokensForETH, "0x18cbafe5");

// Token-in (both token selectors share the layout)
for (const fn of ["swapExactTokensForTokens", "swapExactTokensForTokensSupportingFeeOnTransferTokens"] as const) {
  const cd = encodeFunctionData({
    abi: routerAbi, functionName: fn,
    args: [2500000n, 2400000n, [TOK_A, TOK_B, TOK_C], OWNER, deadline],
  });
  const d = decodeSwapCalldata(cd, 0n);
  assert.equal(d.matched, true, fn);
  assert.equal(d.tokenIn, getAddress(TOK_A), fn);
  assert.equal(d.tokenOut, getAddress(TOK_C), fn);
  assert.equal(d.tokenAmount, "2500000", fn);
}

// ETH-in: tokenAmount is the native value; tokenIn is first path element (WETH)
{
  const cd = encodeFunctionData({
    abi: routerAbi, functionName: "swapExactETHForTokens",
    args: [1900000000000000000n, [TOK_B, TOK_A], OWNER, deadline],
  });
  const d = decodeSwapCalldata(cd, 1000000000000000000n);
  assert.equal(d.matched, true);
  assert.equal(d.tokenIn, getAddress(TOK_B));
  assert.equal(d.tokenOut, getAddress(TOK_A));
  assert.equal(d.tokenAmount, "1000000000000000000");
}

// ETH-out: tokenOut is the last path element (must be WETH for a valid swap)
{
  const cd = encodeFunctionData({
    abi: routerAbi, functionName: "swapExactTokensForETH",
    args: [500000n, 400000n, [TOK_A, TOK_B], OWNER, deadline],
  });
  const d = decodeSwapCalldata(cd, 0n);
  assert.equal(d.matched, true);
  assert.equal(d.tokenIn, getAddress(TOK_A));
  assert.equal(d.tokenOut, getAddress(TOK_B));
  assert.equal(d.tokenAmount, "500000");
}

// Non-swap / malformed → unmatched zeros (fail closed, never a partial decode)
const zeros = { tokenIn: ZERO_ADDRESS, tokenAmount: "0", tokenOut: ZERO_ADDRESS, matched: false };
const transferCd = encodeFunctionData({
  abi: [{ type: "function", name: "transfer", stateMutability: "nonpayable", inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }], outputs: [{ name: "", type: "bool" }] }] as const,
  functionName: "transfer", args: [OWNER, 1n],
});
assert.deepEqual(decodeSwapCalldata(transferCd, 0n), zeros);
assert.deepEqual(decodeSwapCalldata("0x", 0n), zeros);
const validCd = encodeFunctionData({
  abi: routerAbi, functionName: "swapExactTokensForTokens",
  args: [1n, 1n, [TOK_A, TOK_C], OWNER, deadline],
});
assert.deepEqual(decodeSwapCalldata(validCd.slice(0, 42) as Hex, 0n), zeros, "short calldata");
assert.deepEqual(decodeSwapCalldata(validCd.slice(0, validCd.length - 20) as Hex, 0n), zeros, "truncated path");
// Empty path array is malformed for a swap
const emptyPathCd = encodeFunctionData({
  abi: routerAbi, functionName: "swapExactTokensForTokens",
  args: [1n, 1n, [], OWNER, deadline],
});
assert.deepEqual(decodeSwapCalldata(emptyPathCd, 0n), zeros, "empty path");

console.log("receipts OK — root:", tree.root, "| score:", good.score, "| capped:", capped.score);
console.log("swap decoder OK — 4 selectors, malformed calldata fails closed");
