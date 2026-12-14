/**
 * report.ts test — run with: npm run test:report
 * Asserts: governance report sections, locally recomputed summary counts,
 * policy snapshot from passed values, `|` escaping in table fields,
 * verification section from anchored entries, empty-receipts handling,
 * and determinism given a fixed generatedAt.
 */
import assert from "node:assert/strict";
import type { Address, Hex } from "viem";
import { generateGovernanceReport, type GovernanceReportInput } from "../src/report";

const OWNER: Address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const AGENT: Address = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const REGISTRY: Address = "0x5FbDB2315678afecb367f032d93f642f64180aa3";
const ANCHOR: Address = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const ROOT_A = ("0x" + "aa".repeat(32)) as Hex;
const ROOT_B = ("0x" + "bb".repeat(32)) as Hex;

function entry(overrides: {
  nonce?: string;
  target?: string;
  valueWei?: string;
  tokenIn?: string;
  tokenAmount?: string;
  tokenOut?: string;
  status?: "pending" | "anchoring" | "anchored" | "orphaned";
  batchRoot?: Hex | null;
  batchIndex?: number | null;
  valid?: boolean;
  timestamp?: number;
} = {}) {
  return {
    receipt: {
      policyId: "7",
      owner: OWNER,
      agent: AGENT,
      targetContract: (overrides.target ?? "0x1111111111111111111111111111111111111111") as Address,
      functionSelector: "0xa9059cbb" as Hex,
      valueWei: overrides.valueWei ?? "1000",
      nonce: overrides.nonce ?? "1",
      intentHash: ("0x" + "11".repeat(32)) as Hex,
      registry: REGISTRY,
      chainId: 84532,
      executedTxHash: ("0x" + "22".repeat(32)) as Hex,
      blockNumber: "100",
      timestamp: overrides.timestamp ?? 1765804800,
      valid: overrides.valid ?? true,
      tokenIn: (overrides.tokenIn ?? "0x0000000000000000000000000000000000000000") as Address,
      tokenAmount: overrides.tokenAmount ?? "0",
      tokenOut: (overrides.tokenOut ?? "0x0000000000000000000000000000000000000000") as Address,
    },
    status: overrides.status ?? "anchored",
    batchRoot: overrides.batchRoot ?? ROOT_A,
    batchIndex: overrides.batchIndex ?? 0,
    leafIndex: 0,
    proof: [] as Hex[],
  };
}

const baseInput: GovernanceReportInput = {
  policyId: "7",
  policy: {
    owner: OWNER,
    agent: AGENT,
    maxSpendPerTx: 1000000000000000000n,
    maxSpendPerDay: 5000000000000000000n,
    expiryTimestamp: 1893456000n,
    windowStart: 1767225600n,
    spentInWindow: 2500000000000000000n,
    revoked: false,
  },
  owner: OWNER,
  agent: AGENT,
  registry: REGISTRY,
  anchor: ANCHOR,
  receipts: [
    entry({ nonce: "1", valueWei: "1000", status: "anchored", batchRoot: ROOT_A, batchIndex: 0 }),
    entry({
      nonce: "2", valueWei: "2000", target: "0x2222222222222222222222222222222222222222",
      status: "anchored", batchRoot: ROOT_B, batchIndex: 1, timestamp: 1765891200,
      tokenIn: "0x3333333333333333333333333333333333333333",
      tokenAmount: "500",
      tokenOut: "0x4444444444444444444444444444444444444444",
    }),
    entry({ nonce: "3", valueWei: "4000", status: "pending", batchRoot: null, batchIndex: null }),
    entry({ nonce: "4", valueWei: "8000", status: "orphaned", batchRoot: null, batchIndex: null }),
    entry({ nonce: "5", valueWei: "16000", status: "anchoring", batchRoot: ROOT_A, batchIndex: 0 }),
  ],
  generatedAt: 1700000000,
};

const report = generateGovernanceReport(baseInput);

// --- sections present ---
for (const heading of ["# Horkos Governance Report", "## Policy snapshot", "## Summary", "## Receipts", "## Verification"]) {
  assert.ok(report.includes(heading), `missing section: ${heading}`);
}

// --- policy snapshot from passed values ---
assert.ok(report.includes(`Policy #7`));
assert.ok(report.includes(OWNER), "owner in snapshot");
assert.ok(report.includes(AGENT), "agent in snapshot");
assert.ok(report.includes(REGISTRY), "registry in snapshot");
assert.ok(report.includes(ANCHOR), "anchor in snapshot");
assert.ok(report.includes("1000000000000000000"), "maxSpendPerTx in snapshot");
assert.ok(report.includes("5000000000000000000"), "maxSpendPerDay in snapshot");
assert.ok(report.includes("1893456000"), "expiry in snapshot");
assert.ok(report.includes("active"), "status active (not revoked, expiry after generatedAt)");

// Revoked and expired statuses derive from passed policy + generatedAt, not wall clock.
const revokedReport = generateGovernanceReport({
  ...baseInput,
  policy: { ...baseInput.policy, revoked: true },
});
assert.ok(revokedReport.includes("revoked"));
const expiredReport = generateGovernanceReport({
  ...baseInput,
  policy: { ...baseInput.policy, expiryTimestamp: 1600000000n },
});
assert.ok(expiredReport.includes("expired"));

// --- summary counts recomputed locally ---
assert.ok(report.includes("Total receipts: 5"), "total receipts");
assert.ok(report.includes("anchored: 2"), "anchored count");
assert.ok(report.includes("pending: 1"), "pending count");
assert.ok(report.includes("anchoring: 1"), "anchoring count");
assert.ok(report.includes("orphaned: 1"), "orphaned count");
assert.ok(report.includes("31000"), "total valueWei = 1000+2000+4000+8000+16000");
assert.ok(report.includes("Distinct targets: 2"), "distinct targets");

// --- receipts table rows carry hash/nonce/token-or-value/batch ---
assert.ok(report.includes("0x" + "22".repeat(32)), "tx hash in receipts table");
assert.ok(report.includes("500"), "token amount in token-leg column");
// anchored batch root for entry 2 is reflected in verification section
assert.ok(report.includes(ROOT_A), "batch root A in verification");
assert.ok(report.includes(ROOT_B), "batch root B in verification");
assert.ok(report.includes("Anchored receipts: 2"), "verification anchored count from statuses");

// --- determinism given generatedAt ---
assert.equal(generateGovernanceReport(baseInput), report, "same input -> identical report");
assert.ok(report.includes(new Date(1700000000 * 1000).toISOString()), "generatedAt rendered deterministically");

// --- pipe escaping in fields ---
const evil = generateGovernanceReport({
  ...baseInput,
  policyId: "7|evil",
  receipts: [entry({ target: "0x111|222" as never })],
});
assert.ok(evil.includes("7\\|evil"), "pipe in policyId must be escaped as \\|");
assert.ok(evil.includes("0x111\\|222"), "pipe in target must be escaped as \\|");
assert.ok(!evil.includes("7|evil"), "unescaped pipe field must not appear");

// --- empty receipts ---
const empty = generateGovernanceReport({ ...baseInput, receipts: [] });
assert.ok(empty.includes("## Summary") && empty.includes("## Receipts") && empty.includes("## Verification"));
assert.ok(empty.includes("Total receipts: 0"));
assert.ok(empty.includes("anchored: 0"));
assert.ok(empty.includes("No receipts"));
assert.ok(empty.includes("Anchored receipts: 0"));

console.log("report OK — sections, counts, snapshot, verification, escaping, empty receipts");
