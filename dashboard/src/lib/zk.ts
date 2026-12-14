/**
 * zk.ts — onchain ZK proof verification for the dashboard (Phase 4).
 *
 * Read-only: a single `eth_call` (viem `readContract`) against the
 * `ZKComplianceVerifier.verifyProof` view passthrough. No wallet, no
 * transaction, no proving in the browser. The ABI fragment below is local
 * by design (mirrors contracts/src/zk/ZKComplianceVerifier.sol) — this
 * module deliberately does not import from sdk/.
 *
 * Outcomes are kept distinct so the UI never conflates them:
 *  - "valid"        verifier returned true
 *  - "invalid"      verifier returned false (proof does not check out onchain)
 *  - "parse-error"  proof JSON failed local parse/validation (never sent)
 *  - "rpc-error"    the eth_call itself failed (network/RPC/revert)
 *  - "unconfigured" no usable verifier address (?zkVerifier= / VITE_ZK_VERIFIER)
 */
import { getAddress, isAddress, type Address } from "viem";
import {
  parseZkProof,
  parseZkProofJsonText,
  ZkProofParseError,
  type ZkProof,
} from "./verify";

/**
 * Local ABI fragment for the verifier view passthrough:
 * verifyProof(uint256,address,uint256,bytes32,bytes32,bytes32,bytes32,
 *             bytes32,bytes32,uint256,uint[2],uint[2][2],uint[2]) returns(bool)
 * i.e. (policyId, asset, nonce, policyCommitment, allowlistRoot, intentHash,
 *       nullifier, spendStateBefore, spendStateAfter, nowTs, proofA, proofB, proofC).
 */
export const zkComplianceVerifierAbi = [
  {
    type: "function",
    name: "verifyProof",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "asset", type: "address" },
      { name: "nonce", type: "uint256" },
      { name: "policyCommitment", type: "bytes32" },
      { name: "allowlistRoot", type: "bytes32" },
      { name: "intentHash", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "spendStateBefore", type: "bytes32" },
      { name: "spendStateAfter", type: "bytes32" },
      { name: "nowTs", type: "uint256" },
      { name: "proof", type: "uint256[8]" }, // flattened [a0,a1,b00,b01,b10,b11,c0,c1]
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

/**
 * Minimal structural view of a viem PublicClient's readContract, scoped to
 * the verifyProof call. Structural (not `PublicClient`) so any public
 * client — and test fakes — satisfy it without generic-parameter friction.
 */
export interface ZkVerifierReadClient {
  readContract(args: {
    address: Address;
    abi: typeof zkComplianceVerifierAbi;
    functionName: "verifyProof";
    args: ReturnType<typeof zkProofToVerifyArgs>;
  }): Promise<boolean>;
}

export type ZkVerificationResult =
  | { status: "valid"; proof: ZkProof }
  | { status: "invalid"; proof: ZkProof; reason: string }
  | { status: "parse-error"; reason: string }
  | { status: "rpc-error"; proof: ZkProof | null; reason: string }
  | { status: "unconfigured"; proof: ZkProof | null; reason: string };

function envVerifierAddress(): string {
  const env = (import.meta as { env?: Record<string, string | undefined> }).env;
  return env?.VITE_ZK_VERIFIER ?? "";
}

/**
 * Resolve the ZK verifier address: explicit value (the UI field, seeded
 * from the query/env at startup) wins, then `?zkVerifier=` in the page URL,
 * then the `VITE_ZK_VERIFIER` env default. Returns null when unset/invalid.
 */
export function resolveZkVerifierAddress(explicit?: string | null): Address | null {
  let candidate = (explicit ?? "").trim();
  if (!candidate && typeof window !== "undefined") {
    candidate = new URLSearchParams(window.location.search).get("zkVerifier")?.trim() ?? "";
  }
  if (!candidate) candidate = envVerifierAddress().trim();
  return candidate && isAddress(candidate) ? getAddress(candidate) : null;
}

/** Map a parsed proof to the verifyProof argument tuple (locked order above). */
export function zkProofToVerifyArgs(proof: ZkProof) {
  // Flattened in Solidity-ready G2 order [a0,a1,b01,b00,b11,b10,c0,c1].
  const flatProof: [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] = [
    BigInt(proof.proof.a[0]), BigInt(proof.proof.a[1]),
    BigInt(proof.proof.b[0][1]), BigInt(proof.proof.b[0][0]),
    BigInt(proof.proof.b[1][1]), BigInt(proof.proof.b[1][0]),
    BigInt(proof.proof.c[0]), BigInt(proof.proof.c[1]),
  ];
  return [
    BigInt(proof.policyId),
    proof.asset,
    BigInt(proof.nonce),
    proof.policyCommitment,
    proof.allowlistRoot,
    proof.intentHash,
    proof.nullifier,
    proof.spendStateBefore,
    proof.spendStateAfter,
    BigInt(proof.nowTs),
    flatProof,
  ] as const;
}

function rpcErrorReason(err: unknown): string {
  const short = (err as { shortMessage?: unknown } | null)?.shortMessage;
  if (typeof short === "string" && short) return short;
  const msg = err instanceof Error ? err.message : String(err);
  return msg.split("\n")[0] ?? msg;
}

/**
 * Verify a ZK proof onchain via the verifier's view passthrough.
 * Pass exactly one of `proof` (already-parsed JSON value) or `proofText`
 * (raw textarea/file contents). Never throws: every failure mode is
 * reported as a distinct {@link ZkVerificationResult} status.
 */
export async function verifyZkProofOnchain(args: {
  client: ZkVerifierReadClient;
  verifierAddress?: string | null;
  proof?: unknown;
  proofText?: string;
}): Promise<ZkVerificationResult> {
  let proof: ZkProof;
  try {
    proof =
      args.proofText !== undefined
        ? parseZkProofJsonText(args.proofText)
        : parseZkProof(args.proof);
  } catch (err) {
    const reason =
      err instanceof ZkProofParseError
        ? err.message
        : `proof JSON: ${err instanceof Error ? err.message : String(err)}`;
    return { status: "parse-error", reason };
  }

  const verifierAddress = resolveZkVerifierAddress(args.verifierAddress);
  if (!verifierAddress) {
    return {
      status: "unconfigured",
      proof,
      reason:
        "No ZKComplianceVerifier address configured — set ?zkVerifier=0x… in the URL or VITE_ZK_VERIFIER.",
    };
  }

  try {
    const ok = await args.client.readContract({
      address: verifierAddress,
      abi: zkComplianceVerifierAbi,
      functionName: "verifyProof",
      args: zkProofToVerifyArgs(proof),
    });
    return ok
      ? { status: "valid", proof }
      : {
          status: "invalid",
          proof,
          reason:
            "ZKComplianceVerifier.verifyProof returned false — the proof does not verify against its public signals onchain.",
        };
  } catch (err) {
    return { status: "rpc-error", proof, reason: `verifyProof eth_call failed: ${rpcErrorReason(err)}` };
  }
}
