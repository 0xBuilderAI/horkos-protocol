/**
 * report.ts — dashboard-local mirror of sdk/src/report.ts (Phase 5).
 *
 * Deliberately duplicated: the dashboard must not import sdk/ internals
 * (see lib/types.ts). Keep the rendering in lockstep with the SDK
 * generator — same sections, same locally recomputed summary, same
 * `|` escaping, pure and deterministic given `generatedAt`.
 */
import type { Address } from "viem";
import type { PolicyView, ReceiptExportEntry } from "./types";

export interface GovernanceReportInput {
  policyId: string;
  policy: PolicyView;
  owner: Address;
  agent: Address;
  registry: Address;
  anchor?: Address;
  receipts: readonly ReceiptExportEntry[];
  /** Unix seconds — caller-supplied so output is deterministic. */
  generatedAt: number;
}

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function escapeCell(value: unknown): string {
  return String(value ?? "")
    .replace(/[|\r\n]+/g, (m) => (m.includes("|") ? "\\|" : " "))
    .replace(/\s*\n\s*/g, " ");
}

function isoFromSeconds(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "—";
  const d = new Date(seconds * 1000);
  return Number.isNaN(d.getTime()) ? "—" : d.toISOString();
}

function fmtExpiry(value: bigint): string {
  const raw = value.toString();
  const iso = isoFromSeconds(Number(raw));
  return iso === "—" ? escapeCell(raw) : `${escapeCell(raw)} (${escapeCell(iso)})`;
}

export function policyStatusFrom(
  policy: Pick<PolicyView, "revoked" | "expiryTimestamp">,
  nowSeconds: number,
): "revoked" | "expired" | "active" {
  if (policy.revoked) return "revoked";
  if (policy.expiryTimestamp <= BigInt(Math.floor(nowSeconds))) return "expired";
  return "active";
}

export function generateGovernanceReport(input: GovernanceReportInput): string {
  const { policy, receipts } = input;
  const generatedIso = isoFromSeconds(input.generatedAt);
  const status = policyStatusFrom(policy, input.generatedAt);

  const counts: Record<string, number> = { pending: 0, anchoring: 0, anchored: 0, orphaned: 0 };
  let totalValue = 0n;
  const targets = new Set<string>();
  let validCount = 0;
  let invalidCount = 0;
  for (const entry of receipts) {
    counts[entry.status] = (counts[entry.status] ?? 0) + 1;
    try {
      totalValue += BigInt(entry.receipt.valueWei);
    } catch {
      /* malformed value contributes 0 — the row still renders below */
    }
    targets.add(String(entry.receipt.targetContract).toLowerCase());
    if (entry.receipt.valid) validCount += 1;
    else invalidCount += 1;
  }
  const anchoredCount = counts["anchored"] ?? 0;

  const roots = new Map<string, number | null>();
  for (const entry of receipts) {
    if (entry.batchRoot) {
      const key = String(entry.batchRoot);
      if (!roots.has(key)) roots.set(key, entry.batchIndex);
    }
  }
  const rootList = [...roots.entries()].sort((a, b) => {
    const ai = a[1] ?? Number.MAX_SAFE_INTEGER;
    const bi = b[1] ?? Number.MAX_SAFE_INTEGER;
    return ai - bi || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  });

  const lines: string[] = [];
  lines.push(`# Horkos Governance Report — Policy #${escapeCell(input.policyId)}`);
  lines.push("");
  lines.push(`Generated at: ${escapeCell(generatedIso)} (${escapeCell(input.generatedAt)} unix seconds)`);
  lines.push("");

  lines.push("## Policy snapshot");
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("| --- | --- |");
  lines.push(`| Policy ID | ${escapeCell(input.policyId)} |`);
  lines.push(`| Owner | ${escapeCell(input.owner ?? policy.owner)} |`);
  lines.push(`| Agent | ${escapeCell(input.agent ?? policy.agent)} |`);
  lines.push(`| Registry | ${escapeCell(input.registry)} |`);
  lines.push(`| Anchor | ${escapeCell(input.anchor ?? "—")} |`);
  lines.push(`| Max spend per tx (wei) | ${escapeCell(policy.maxSpendPerTx.toString())} |`);
  lines.push(`| Max spend per day (wei) | ${escapeCell(policy.maxSpendPerDay.toString())} |`);
  lines.push(`| Expiry | ${fmtExpiry(policy.expiryTimestamp)} |`);
  lines.push(`| Window start | ${fmtExpiry(policy.windowStart)} |`);
  lines.push(`| Spent in window (wei) | ${escapeCell(policy.spentInWindow.toString())} |`);
  lines.push(`| Status | ${escapeCell(status)} |`);
  lines.push("");

  lines.push("## Summary");
  lines.push("");
  lines.push(`- Total receipts: ${receipts.length}`);
  lines.push(`- anchored: ${counts["anchored"] ?? 0}`);
  lines.push(`- pending: ${counts["pending"] ?? 0}`);
  lines.push(`- anchoring: ${counts["anchoring"] ?? 0}`);
  lines.push(`- orphaned: ${counts["orphaned"] ?? 0}`);
  lines.push(`- Valid receipts: ${validCount}`);
  lines.push(`- Invalid receipts: ${invalidCount}`);
  lines.push(`- Total value (wei): ${totalValue.toString()}`);
  lines.push(`- Distinct targets: ${targets.size}`);
  lines.push("");

  lines.push("## Receipts");
  lines.push("");
  if (receipts.length === 0) {
    lines.push("No receipts in this export.");
    lines.push("");
  } else {
    lines.push("| Date | Tx hash | Nonce | Target | Selector | Token leg / value (wei) | Status | Batch |");
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const entry of receipts) {
      const r = entry.receipt;
      const hasToken =
        r.tokenAmount !== "0" ||
        r.tokenIn.toLowerCase() !== ZERO_ADDRESS ||
        r.tokenOut.toLowerCase() !== ZERO_ADDRESS;
      const leg = hasToken ? `${r.tokenAmount} ${r.tokenIn} -> ${r.tokenOut}` : `${r.valueWei}`;
      const batch = entry.batchIndex != null ? `#${entry.batchIndex}` : "—";
      lines.push(
        `| ${escapeCell(isoFromSeconds(r.timestamp))} | ${escapeCell(r.executedTxHash)} | ${escapeCell(r.nonce)} | ${escapeCell(r.targetContract)} | ${escapeCell(r.functionSelector)} | ${escapeCell(leg)} | ${escapeCell(entry.status)} | ${escapeCell(batch)} |`,
      );
    }
    lines.push("");
  }

  lines.push("## Verification");
  lines.push("");
  lines.push(`- Anchored receipts: ${anchoredCount}`);
  lines.push(`- Anchor contract: ${escapeCell(input.anchor ?? "—")}`);
  if (rootList.length === 0) {
    lines.push("- Batch roots: none");
  } else {
    lines.push("- Batch roots:");
    for (const [root, batchIndex] of rootList) {
      lines.push(`  - ${escapeCell(batchIndex != null ? `#${batchIndex}` : "—")} ${escapeCell(root)}`);
    }
  }
  lines.push("");
  lines.push(
    "Anchoring proves a receipt existed at anchor time; verify inclusion by recomputing each leaf from the receipt fields and folding its proof to the batch root above.",
  );
  lines.push("");

  return lines.join("\n");
}
