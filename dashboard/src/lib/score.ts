/**
 * score.ts — local recomputation of the agent compliance score.
 *
 * Mirrors the documented SDK formula (sdk/src/receipts.ts
 * `computeAgentScore`) exactly, computed over the receipts loaded in the
 * browser — the dashboard never imports the SDK and never trusts a
 * precomputed score:
 *   volume:    up to 50 pts — 5 pts per valid receipt, capped at 50
 *   diversity: up to 30 pts — 10 pts per distinct valid target, capped at 30
 *   value:     up to 20 pts — total valid valueWei ≥ 1 ETH → 20,
 *              ≥ 0.1 ETH → 10, > 0 → 5, else 0
 *   any invalid receipt caps the total at 49.
 *
 * Entries journaled as `orphaned` (reorged-out per spec §5.1/D3) are
 * excluded from scoring entirely, matching the pipeline rule that
 * orphaned entries never enter batches or scores.
 */
import { getAddress } from "viem";
import type { ComplianceReceiptV2, ReceiptExportEntry } from "./types";

export interface AgentScoreBreakdown {
  score: number; // 0–100, after the invalid cap
  volumePoints: number; // 0–50, before cap
  diversityPoints: number; // 0–30, before cap
  valuePoints: number; // 0–20, before cap
  uncappedScore: number;
  cappedAt49: boolean;
  validCount: number;
  invalidCount: number;
  distinctTargets: number;
  totalValueWei: string;
}

export function computeAgentScoreLocal(
  entries: Pick<ReceiptExportEntry, "receipt" | "status">[],
): AgentScoreBreakdown {
  const receipts: ComplianceReceiptV2[] = entries
    .filter((e) => e.status !== "orphaned")
    .map((e) => e.receipt);
  const valid = receipts.filter((r) => r.valid);
  const invalidCount = receipts.length - valid.length;
  const targets = new Set(valid.map((r) => getAddress(r.targetContract).toLowerCase()));
  const total = valid.reduce((sum, r) => sum + BigInt(r.valueWei), 0n);

  const volumePoints = Math.min(50, valid.length * 5);
  const diversityPoints = Math.min(30, targets.size * 10);
  let valuePoints = 0;
  if (total >= 10n ** 18n) valuePoints = 20;
  else if (total >= 10n ** 17n) valuePoints = 10;
  else if (total > 0n) valuePoints = 5;

  const uncappedScore = volumePoints + diversityPoints + valuePoints;
  const cappedAt49 = invalidCount > 0 && uncappedScore > 49;
  const score = invalidCount > 0 ? Math.min(uncappedScore, 49) : uncappedScore;

  return {
    score: Math.min(100, Math.max(0, score)),
    volumePoints,
    diversityPoints,
    valuePoints,
    uncappedScore,
    cappedAt49,
    validCount: valid.length,
    invalidCount,
    distinctTargets: targets.size,
    totalValueWei: total.toString(),
  };
}
