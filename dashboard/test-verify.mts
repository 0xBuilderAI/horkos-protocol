/**
 * test-verify.mts — standalone check that dashboard-local verification
 * rejects tampered receipts (plan Task 3, Step 1 / Review Focus:
 * "Dashboard inclusion verification must fail on a tampered receipt even
 * when all other data is served by an untrusted file").
 *
 * Run:  npm run test-verify        (from dashboard/, uses tsx)
 *   or: npx tsx test-verify.mts
 *
 * Exit code 0 = all checks passed, 1 = a check failed.
 * Builds a 3-leaf tree with the SAME sorted-pair hashing as
 * ComplianceAnchor.verifyInclusion, verifies leaf 0's proof, then shows
 * recomputing the leaf from a tampered receipt (changed valueWei /
 * flipped valid) no longer folds to the root.
 */
import { hashPairLocal, hashReceiptV2Local, verifyInclusionLocal, verifyReceiptLocal } from "./src/lib/verify";
import { computeAgentScoreLocal } from "./src/lib/score";
import type { ComplianceReceiptV2, ReceiptExportEntry } from "./src/lib/types";

let failures = 0;
function check(name: string, cond: boolean) {
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}`);
  if (!cond) failures++;
}

const ZERO_ADDR = "0x0000000000000000000000000000000000000000" as const;
function receipt(overrides: Partial<ComplianceReceiptV2> = {}): ComplianceReceiptV2 {
  return {
    policyId: "1",
    owner: "0x1111111111111111111111111111111111111111",
    agent: "0x2222222222222222222222222222222222222222",
    targetContract: "0x3333333333333333333333333333333333333333",
    functionSelector: "0xa9059cbb",
    valueWei: "1000000000000000000",
    nonce: "1",
    intentHash: ("0x" + "aa".repeat(32)) as ComplianceReceiptV2["intentHash"],
    registry: "0x4444444444444444444444444444444444444444",
    chainId: 84532,
    executedTxHash: ("0x" + "bb".repeat(32)) as ComplianceReceiptV2["executedTxHash"],
    blockNumber: "12345",
    timestamp: 1765804800,
    valid: true,
    tokenIn: ZERO_ADDR,
    tokenAmount: "0",
    tokenOut: ZERO_ADDR,
    ...overrides,
  };
}

// 3 receipts -> leaves; odd leaf duplicated when folding (mirrors SDK tree).
const receipts = [
  receipt({ nonce: "1" }),
  receipt({ nonce: "2", valueWei: "2000", targetContract: "0x5555555555555555555555555555555555555555" }),
  receipt({ nonce: "3", valueWei: "0", tokenIn: "0x6666666666666666666666666666666666666666", tokenAmount: "500", tokenOut: "0x7777777777777777777777777777777777777777" }),
];
const leaves = receipts.map(hashReceiptV2Local);
const left = hashPairLocal(leaves[0]!, leaves[1]!);
const right = hashPairLocal(leaves[2]!, leaves[2]!); // odd leaf duplicated
const root = hashPairLocal(left, right);
const proof0 = [leaves[1]!, right];

check("leaf 0 inclusion proof verifies against root", verifyInclusionLocal(leaves[0]!, proof0, root));
check("wrong root is rejected", !verifyInclusionLocal(leaves[0]!, proof0, hashPairLocal(leaves[0]!, leaves[2]!)));

// Tamper 1: attacker inflates valueWei in the served export file.
const tamperedValue = { ...receipts[0]!, valueWei: "999000000000000000000" };
check(
  "tampered valueWei receipt FAILS inclusion (leaf recomputed locally)",
  !verifyInclusionLocal(hashReceiptV2Local(tamperedValue), proof0, root),
);

// Tamper 2: attacker flips the validity flag.
const tamperedValid = { ...receipts[0]!, valid: false };
check(
  "tampered valid-flag receipt FAILS inclusion",
  !verifyInclusionLocal(hashReceiptV2Local(tamperedValid), proof0, root),
);

// End-to-end through the export-entry verifier the UI uses.
const entry: ReceiptExportEntry = {
  receipt: receipts[0]!,
  status: "anchored",
  batchRoot: root,
  batchIndex: 0,
  leafIndex: 0,
  proof: proof0,
};
check("verifyReceiptLocal accepts the genuine export entry", verifyReceiptLocal(entry).ok);
const forged: ReceiptExportEntry = { ...entry, receipt: tamperedValue };
const forgedResult = verifyReceiptLocal(forged);
check("verifyReceiptLocal REJECTS a tampered export entry", !forgedResult.ok && forgedResult.leaf !== null);

// Score formula spot-check: 3 valid receipts, 2 distinct targets, 1.002 ETH
// moved -> volume 15 + diversity 20 + value 20 = 55; adding an invalid
// receipt caps at 49.
const entries: ReceiptExportEntry[] = receipts.map((r, i) => ({
  receipt: r,
  status: "anchored",
  batchRoot: root,
  batchIndex: 0,
  leafIndex: i,
  proof: [],
}));
const good = computeAgentScoreLocal(entries);
check(`score breakdown 15/20/20 = 55 (got ${good.volumePoints}/${good.diversityPoints}/${good.valuePoints} = ${good.score})`, good.score === 55);
const withInvalid = computeAgentScoreLocal([
  ...entries,
  { receipt: { ...receipts[0]!, nonce: "99", valid: false }, status: "anchored" },
]);
check(`invalid receipt caps score at 49 (got ${withInvalid.score})`, withInvalid.score === 49 && withInvalid.cappedAt49);

if (failures > 0) {
  // Throwing (rather than process.exit) keeps this file free of Node types
  // so the dashboard's browser tsconfig can typecheck it; tsx exits 1.
  throw new Error(`${failures} check(s) FAILED`);
}
console.log("\nAll verification checks passed.");
