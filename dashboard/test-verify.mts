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
import {
  assembleZkPublicSignals,
  BN254_PRIME,
  hashPairLocal,
  hashReceiptV2Local,
  parseZkProof,
  parseZkProofJsonText,
  verifyInclusionLocal,
  verifyReceiptLocal,
  ZK_PUBLIC_SIGNAL_ORDER,
} from "./src/lib/verify";
import { zkProofToVerifyArgs } from "./src/lib/zk";
import { activityByDay, allowancePercent, capFleetIds, explorerTxUrl, humanAction, isNearCap, latestPolicyIds, mergePolicyIds, merkleSteps, policyStatus } from "./src/lib/policy";
import { chainForRpc, parseCapEther, validatePolicyDraft } from "./src/lib/wallet";
import { generateGovernanceReport } from "./src/lib/report";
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

// --- ZK proof of compliance (Phase 4): parse/validate + signal assembly ---
// Distinct small values per field so a wrong signal order cannot pass.
const zkBytes32 = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as `0x${string}`;
const zkFixture = {
  policyId: "7",
  asset: "0x0000000000000000000000000000000000000000",
  nonce: "42",
  policyCommitment: zkBytes32(0x11),
  allowlistRoot: zkBytes32(0x22),
  intentHash: zkBytes32(0x33),
  nullifier: zkBytes32(0x44),
  spendStateBefore: zkBytes32(0x55),
  spendStateAfter: zkBytes32(0x66),
  nowTs: "1765804800",
  proof: { a: ["1", "2"], b: [["3", "4"], ["5", "6"]], c: ["7", "8"] },
};

let zkParsed: ReturnType<typeof parseZkProof> | null = null;
try {
  zkParsed = parseZkProofJsonText(JSON.stringify(zkFixture));
  check("ZK proof JSON (locked shape) parses", true);
} catch (err) {
  check(`ZK proof JSON (locked shape) parses (threw: ${String(err)})`, false);
}
if (zkParsed) {
  check("ZK parsed fields normalized (policyId/asset/nonce/nowTs)", zkParsed.policyId === "7" && zkParsed.asset === zkFixture.asset && zkParsed.nonce === "42" && zkParsed.nowTs === "1765804800");
  check(
    "ZK public-signal order is the locked 9-signal list (D5)",
    JSON.stringify(ZK_PUBLIC_SIGNAL_ORDER) ===
      JSON.stringify(["policyCommitment", "allowlistRoot", "intentHash", "nullifier", "spendStateBefore", "spendStateAfter", "nowTs", "asset", "nonce"]),
  );
  const signals = assembleZkPublicSignals(zkParsed);
  const expectedSignals = [
    BigInt(zkParsed.policyCommitment),
    BigInt(zkParsed.allowlistRoot),
    BigInt(zkParsed.intentHash), // intentHashStruct from JSON `intentHash`
    BigInt(zkParsed.nullifier),
    BigInt(zkParsed.spendStateBefore),
    BigInt(zkParsed.spendStateAfter),
    BigInt(zkParsed.nowTs),
    BigInt(zkParsed.asset),
    BigInt(zkParsed.nonce),
  ];
  check(
    "ZK signal assembly matches locked order [commitment, root, intentHash, nullifier, before, after, nowTs, asset, nonce]",
    signals.length === 9 && signals.every((s, i) => s === expectedSignals[i]),
  );
  const vargs = zkProofToVerifyArgs(zkParsed);
  check(
    "ZK verifyProof args map (policyId, asset, nonce, 6x bytes32, nowTs, flattened proof[8])",
    vargs[0] === 7n &&
      vargs[1] === zkParsed.asset &&
      vargs[2] === 42n &&
      vargs[3] === zkParsed.policyCommitment &&
      vargs[4] === zkParsed.allowlistRoot &&
      vargs[5] === zkParsed.intentHash &&
      vargs[6] === zkParsed.nullifier &&
      vargs[7] === zkParsed.spendStateBefore &&
      vargs[8] === zkParsed.spendStateAfter &&
      vargs[9] === 1765804800n &&
      vargs[10].length === 8 &&
      vargs[10][0] === 1n && vargs[10][1] === 2n &&
      vargs[10][2] === 4n && vargs[10][3] === 3n && vargs[10][4] === 6n && vargs[10][5] === 5n && // G2 pairs reversed
      vargs[10][6] === 7n && vargs[10][7] === 8n,
  );
}

function zkParseThrows(name: string, fn: () => unknown) {
  try {
    fn();
    check(name, false);
  } catch {
    check(name, true);
  }
}
const zkClone = () => JSON.parse(JSON.stringify(zkFixture)) as typeof zkFixture;

zkParseThrows("ZK parse rejects non-JSON text", () => parseZkProofJsonText("{not json"));
zkParseThrows("ZK parse rejects top-level array", () => parseZkProof([]));
zkParseThrows("ZK parse rejects missing nullifier", () => {
  const c = zkClone() as Record<string, unknown>;
  delete c.nullifier;
  return parseZkProof(c);
});
zkParseThrows("ZK parse rejects short bytes32 commitment", () =>
  parseZkProof({ ...zkClone(), policyCommitment: "0x1234" }),
);
zkParseThrows("ZK parse rejects non-hex bytes32 (no 0x)", () =>
  parseZkProof({ ...zkClone(), allowlistRoot: "22".repeat(32) }),
);
zkParseThrows("ZK parse rejects bad asset address", () =>
  parseZkProof({ ...zkClone(), asset: "0x1234" }),
);
zkParseThrows("ZK parse rejects negative nonce", () =>
  parseZkProof({ ...zkClone(), nonce: "-1" }),
);
zkParseThrows("ZK parse rejects float nowTs", () =>
  parseZkProof({ ...zkClone(), nowTs: "1765804800.5" }),
);
zkParseThrows("ZK parse rejects proof.a with 3 points", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, a: ["1", "2", "3"] } }),
);
zkParseThrows("ZK parse rejects proof.b with 1 row", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, b: [["3", "4"]] } }),
);
// Tampered proof points must be rejected at parse, before any RPC call.
zkParseThrows("ZK parse rejects tampered proof point (hex string)", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, a: ["0x01", "2"] } }),
);
zkParseThrows("ZK parse rejects tampered proof point (non-decimal chars)", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, a: ["12a3", "2"] } }),
);
zkParseThrows("ZK parse rejects tampered proof point (number, not string)", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, c: [7, "8"] } }),
);
zkParseThrows("ZK parse rejects tampered proof point (empty string)", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, b: [["3", ""], ["5", "6"]] } }),
);
zkParseThrows("ZK parse rejects proof point >= BN254 prime", () =>
  parseZkProof({ ...zkClone(), proof: { ...zkFixture.proof, a: [BN254_PRIME.toString(), "2"] } }),
);


// --- Dashboard v2 helpers (lib/policy) ---
{
  const r0 = receipts[0]!;
  check("humanAction native send", humanAction(r0).startsWith("Send ") || humanAction(r0).startsWith("Call "));
  const tok = { ...r0, tokenIn: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", tokenAmount: "60000000", tokenOut: "0x2222222222222222222222222222222222222222", functionSelector: "0xa9059cbb" } as typeof r0;
  check("humanAction ERC20 transfer", humanAction(tok).startsWith("Transfer 60000000"));
  const swap = { ...tok, functionSelector: "0x38ed1739" } as typeof r0;
  check("humanAction swap", humanAction(swap).startsWith("Swap 60000000"));
  check("explorer URL sepolia", explorerTxUrl(84532, "0xabc") === "https://sepolia.basescan.org/tx/0xabc");
  check("explorer URL unknown chain null", explorerTxUrl(31337, "0xabc") === null);
  const entries = receipts.map((receipt) => ({ receipt, status: "anchored" as const, batchRoot: null, batchIndex: null, leafIndex: 0, proof: [] }));
  const days = activityByDay(entries);
  check("activityByDay aggregates", days.length >= 1 && days.reduce((n, d) => n + d.count, 0) === entries.length);
  const syn = { ...entries[0]!, leafIndex: 2, proof: ["0x01", "0x02"] as unknown as typeof entries[0]["proof"] };
  const steps = merkleSteps(syn);
  check("merkleSteps length matches proof", steps.length === 2);
  check("merkleSteps sides from leafIndex bits", steps[0]!.side === "right" && steps[1]!.side === "left");
}

// --- Fleet helpers + governance report mirror (Phase 5) ---
{
  check("mergePolicyIds dedupe/sort", JSON.stringify(mergePolicyIds(["3", "1", "3", 2n, null, "x"])) === JSON.stringify(["1", "2", "3"]));
  const cap = capFleetIds(Array.from({ length: 25 }, (_, i) => String(i + 1)));
  check("capFleetIds truncates at 20", cap.ids.length === 20 && cap.total === 25 && cap.truncated);
  check("isNearCap boundaries", isNearCap(85n, 100n) && !isNearCap(84n, 100n) && isNearCap(101n, 100n) && !isNearCap(0n, 0n));
  check("allowancePercent", allowancePercent(50n, 100n) === 50 && allowancePercent(1n, 0n) === null);
  check("policyStatus derivation", policyStatus({ revoked: true, expiryTimestamp: 1n }) === "revoked" && policyStatus({ revoked: false, expiryTimestamp: 1n }, 2000000000) === "expired" && policyStatus({ revoked: false, expiryTimestamp: 9999999999n }, 1700000000) === "active");
  const entries = receipts.map((receipt) => ({ receipt, status: "anchored" as const, batchRoot: null, batchIndex: null, leafIndex: 0, proof: [] }));
  const md = generateGovernanceReport({
    policyId: "1",
    policy: { owner: receipts[0]!.owner, agent: receipts[0]!.agent, maxSpendPerTx: 1000000000000000000n, maxSpendPerDay: 1500000000000000000n, expiryTimestamp: 2000000000n, windowStart: 1700000000n, spentInWindow: 0n, revoked: false },
    owner: receipts[0]!.owner, agent: receipts[0]!.agent,
    registry: receipts[0]!.registry, receipts: entries, generatedAt: 1700000100,
  });
  check("governance report sections", md.includes("Horkos") && md.toLowerCase().includes("receipt") && md.includes(receipts[0]!.executedTxHash));
}

// --- Phase 6 wizard validators + network helpers ---
{
  const throws = (fn: () => unknown): boolean => { try { fn(); return false; } catch { return true; } };
  check("parseCapEther parses decimals", parseCapEther("0.5") === 500000000000000000n && parseCapEther("0") === 0n);
  check("parseCapEther rejects negative/garbage", throws(() => parseCapEther("-1")) && throws(() => parseCapEther("abc")) && throws(() => parseCapEther("")));
  const okDraft = validatePolicyDraft({ agent: "0x1111111111111111111111111111111111111111", perTxEther: "0.1", perDayEther: "0.5", targetsText: "0x2222222222222222222222222222222222222222\n0x2222222222222222222222222222222222222222", expiryDays: "30" });
  check("validatePolicyDraft dedupes targets", okDraft.targets.length === 1 && okDraft.maxPerTx === 100000000000000000n);
  check("validatePolicyDraft rejects perDay<perTx", throws(() => validatePolicyDraft({ agent: okDraft.agent, perTxEther: "0.5", perDayEther: "0.1", targetsText: "0x2222222222222222222222222222222222222222", expiryDays: "30" })));
  check("validatePolicyDraft rejects bad agent/empty targets/expiry bounds", throws(() => validatePolicyDraft({ agent: "0x0000000000000000000000000000000000000000", perTxEther: "0.1", perDayEther: "0.5", targetsText: "0x2222222222222222222222222222222222222222", expiryDays: "30" })) && throws(() => validatePolicyDraft({ agent: okDraft.agent, perTxEther: "0.1", perDayEther: "0.5", targetsText: "", expiryDays: "30" })) && throws(() => validatePolicyDraft({ agent: okDraft.agent, perTxEther: "0.1", perDayEther: "0.5", targetsText: "0x2222222222222222222222222222222222222222", expiryDays: "3651" })));
  check("latestPolicyIds descending slice", latestPolicyIds(25n).join(",") === "25,24,23,22,21,20,19,18,17,16" && latestPolicyIds(3n).join(",") === "3,2,1" && latestPolicyIds(0n).length === 0);
  check("chainForRpc anvil/sepolia", chainForRpc("http://127.0.0.1:8545").id === 31337 && chainForRpc("https://sepolia.base.org").id === 84532);
}

if (failures > 0) {
  // Throwing (rather than process.exit) keeps this file free of Node types
  // so the dashboard's browser tsconfig can typecheck it; tsx exits 1.
  throw new Error(`${failures} check(s) FAILED`);
}
console.log("\nAll verification checks passed.");
