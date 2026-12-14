/**
 * verifier.ts — Horkos Phase 1 off-chain verifier / relayer-side checker.
 *
 * Anyone can run this: it holds no keys and cannot move funds. It recovers
 * the signer from the agent's EIP-712 signature, reads the PolicyRegistry
 * on Base Sepolia, re-checks every rule the contract enforces, and finally
 * *simulates* `validateIntent` via eth_call so the contract itself is the
 * last word. If all pass it emits a ProofOfCompliance.
 *
 * IMPORTANT TRUST NOTE: this off-chain pass is a fast pre-filter + audit
 * log, NOT the security boundary. `verifyAndExecuteIntent` re-checks
 * everything atomically on-chain at execution time (including charging the
 * daily window), so a lying/buggy verifier cannot authorise a bad spend —
 * at worst it wastes a relayer's gas on a tx that reverts.
 */
import {
  createPublicClient,
  decodeErrorResult,
  getAddress,
  http,
  keccak256,
  recoverTypedDataAddress,
  type Address,
  type Chain,
  type PublicClient,
} from "viem";
import { baseSepolia } from "viem/chains";
import { DANGEROUS_SELECTORS, INTENT_TYPES, getHorkosDomain, hashIntent, type SignedIntent } from "./agent-sdk";
import { policyRegistryAbi } from "./abi";

export interface PolicySnapshot {
  owner: Address;
  agent: Address;
  maxSpendPerTx: bigint;
  maxSpendPerDay: bigint;
  expiryTimestamp: bigint;
  windowStart: bigint;
  spentInWindow: bigint;
  revoked: boolean;
}

export interface CheckResult {
  name: string;
  ok: boolean;
  detail: string;
}

/**
 * ProofOfCompliance — Phase 1 stands in a receipt for a proof. The
 * `ProofProvider` seam below is where a ZK prover (e.g. a circuit proving
 * "digest matches a policy whose limits cover value, target allowlisted,
 * not expired" against a storage root) plugs in without touching the
 * verification flow: validate inputs here, prove over the same inputs there.
 */
export interface ProofOfCompliance {
  valid: boolean;
  policyId: bigint;
  signer: Address | null;
  intentHash: `0x${string}` | null;
  checks: CheckResult[];
  /** Machine-readable rejection reasons; empty iff valid. */
  reasons: string[];
  proof: { type: string; payload: unknown } | null;
  evaluatedAtChainTime: bigint | null;
}

export interface ProofContext {
  signed: SignedIntent;
  policy: PolicySnapshot;
  signer: Address;
  intentHash: `0x${string}`;
}

export interface ProofProvider {
  generateProof(ctx: ProofContext): Promise<{ type: string; payload: unknown }>;
}

/** Default Phase-1 provider: records WHAT was verified, proves nothing
 *  cryptographically beyond the signature + on-chain simulation already done. */
export class NoopProofProvider implements ProofProvider {
  async generateProof(ctx: ProofContext) {
    return {
      type: "noop-mvp",
      payload: {
        intentHash: ctx.intentHash,
        policyId: ctx.signed.intent.policyId.toString(),
        agent: ctx.policy.agent,
        target: ctx.signed.intent.targetContract,
        value: ctx.signed.intent.value.toString(),
        note: "MVP receipt only — replace with ZK ProofProvider in Phase 2",
      },
    };
  }
}

export interface VerifierOptions {
  registryAddress: Address;
  /** Defaults to Base Sepolia. RPC URL defaults to the public Base Sepolia endpoint. */
  chain?: Chain;
  rpcUrl?: string | undefined;
  proofProvider?: ProofProvider;
}

export class HorkosVerifier {
  readonly client: PublicClient;
  readonly registryAddress: Address;
  readonly chain: Chain;
  private readonly proofProvider: ProofProvider;

  constructor(opts: VerifierOptions) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(opts.registryAddress)) {
      throw new TypeError(`invalid registryAddress: ${opts.registryAddress}`);
    }
    this.registryAddress = getAddress(opts.registryAddress);
    this.chain = opts.chain ?? baseSepolia;
    this.proofProvider = opts.proofProvider ?? new NoopProofProvider();
    this.client = createPublicClient({
      chain: this.chain,
      transport: http(opts.rpcUrl ?? "https://sepolia.base.org"),
    });
  }

  /** Recover the session-key address that signed this intent. */
  async recoverSigner(signed: SignedIntent): Promise<Address> {
    return recoverTypedDataAddress({
      domain: getHorkosDomain(signed.chainId, signed.verifyingContract),
      types: INTENT_TYPES,
      primaryType: "Intent",
      message: {
        policyId: signed.intent.policyId,
        targetContract: signed.intent.targetContract,
        functionSelector: signed.intent.functionSelector,
        calldataHash: keccak256(signed.intent.calldataPayload),
        value: signed.intent.value,
        timestamp: signed.intent.timestamp,
        nonce: signed.intent.nonce,
      },
      signature: signed.signature,
    });
  }

  async fetchPolicy(policyId: bigint): Promise<PolicySnapshot> {
    const p = await this.client.readContract({
      address: this.registryAddress,
      abi: policyRegistryAbi,
      functionName: "getPolicy",
      args: [policyId],
    });
    return {
      owner: p.owner,
      agent: p.agent,
      maxSpendPerTx: p.maxSpendPerTx,
      maxSpendPerDay: p.maxSpendPerDay,
      expiryTimestamp: p.expiryTimestamp,
      windowStart: p.windowStart,
      spentInWindow: p.spentInWindow,
      revoked: p.revoked,
    };
  }

  private read(params: { functionName: string; args: readonly unknown[] }) {
    return this.client.readContract({
      address: this.registryAddress,
      abi: policyRegistryAbi,
      functionName: params.functionName,
      args: params.args,
    } as never);
  }

  /**
   * Full verification. Never throws for a *bad intent* (returns valid:false
   * with reasons) — only for misconfiguration. Safe to expose to untrusted
   * intents from the network.
   */
  async verify(signed: SignedIntent): Promise<ProofOfCompliance> {
    const checks: CheckResult[] = [];
    const reasons: string[] = [];
    const check = (name: string, ok: boolean, detail: string) => {
      checks.push({ name, ok, detail });
      if (!ok) reasons.push(`${name}: ${detail}`);
      return ok;
    };

    const { intent } = signed;
    let signer: Address | null = null;
    let policy: PolicySnapshot | null = null;
    let chainNow: bigint | null = null;
    let intentHash: `0x${string}` | null = null;

    // 0. Chain binding: a signature made for another chain/registry must
    //    never even reach policy checks.
    check(
      "chain_binding",
      signed.chainId === this.chain.id && getAddress(signed.verifyingContract) === this.registryAddress,
      `signed for chain ${signed.chainId}/${signed.verifyingContract}, verifier is ${this.chain.id}/${this.registryAddress}`,
    );

    // 1. Recover signer (EIP-712). Garbage signature => stop: nothing else
    //    about the intent can be trusted until authorship is established.
    try {
      signer = await this.recoverSigner(signed);
      intentHash = hashIntent(intent, signed.chainId, signed.verifyingContract);
      check("signature_recovery", true, `recovered signer ${signer}`);
    } catch (err) {
      check("signature_recovery", false, `recovery failed: ${err instanceof Error ? err.message : String(err)}`);
      return { valid: false, policyId: intent.policyId, signer, intentHash, checks, reasons, proof: null, evaluatedAtChainTime: null };
    }

    // Chain time (not wall clock) for expiry — the contract judges by block.timestamp.
    try {
      const block = await this.client.getBlock({ blockTag: "latest" });
      chainNow = block.timestamp;
    } catch (err) {
      check("chain_time", false, `could not read latest block: ${err instanceof Error ? err.message : String(err)}`);
    }

    // 2. Fetch the policy from the source of truth.
    try {
      policy = await this.fetchPolicy(intent.policyId);
    } catch (err) {
      check("policy_exists", false, `getPolicy(${intent.policyId}) failed: ${err instanceof Error ? err.message : String(err)}`);
      return { valid: false, policyId: intent.policyId, signer, intentHash, checks, reasons, proof: null, evaluatedAtChainTime: chainNow };
    }
    check("policy_exists", true, `policy ${intent.policyId} found`);

    // 3. Signer must be the policy's scoped agent key.
    check("signer_is_agent", signer === policy.agent, `signer ${signer} vs policy agent ${policy.agent}`);

    // 4. Policy liveness.
    check("policy_not_revoked", !policy.revoked, policy.revoked ? "policy has been revoked" : "active");
    if (chainNow !== null) {
      check(
        "policy_not_expired",
        chainNow <= policy.expiryTimestamp,
        `chainNow=${chainNow} expiry=${policy.expiryTimestamp}`,
      );
      check(
        "intent_not_expired",
        intent.timestamp !== 0n && chainNow <= intent.timestamp,
        `chainNow=${chainNow} deadline=${intent.timestamp}`,
      );
    }

    // 5. Target allowlist (read from chain — never trust the intent's claim).
    const targetAllowed = (await this.read({
      functionName: "isAllowedTarget",
      args: [intent.policyId, intent.targetContract],
    })) as boolean;
    check("target_allowlisted", targetAllowed, `target ${intent.targetContract}`);

    // 6. Selector policy: explicit allowlist if enabled, else denylist.
    const selector = intent.functionSelector.toLowerCase();
    const restricted = (await this.read({
      functionName: "hasSelectorRestrictions",
      args: [intent.policyId, intent.targetContract],
    })) as boolean;
    if (restricted) {
      const allowed = (await this.read({
        functionName: "isSelectorAllowed",
        args: [intent.policyId, intent.targetContract, intent.functionSelector],
      })) as boolean;
      check("selector_allowlisted", allowed, `selector ${selector} on restricted target`);
    } else {
      check(
        "selector_not_dangerous",
        !DANGEROUS_SELECTORS.has(selector as `0x${string}`),
        `selector ${selector} (no allowlist enabled; approve-like selectors are blocked)`,
      );
    }

    // Declared selector must match the payload that will actually execute.
    const payloadSelector = intent.calldataPayload === "0x" ? "0x00000000" : intent.calldataPayload.slice(0, 10).toLowerCase();
    check("selector_matches_calldata", payloadSelector === selector, `declared ${selector} vs payload ${payloadSelector}`);

    // 7. Spend limits + balance + replay, all read from chain state.
    check(
      "within_per_tx_limit",
      intent.value <= policy.maxSpendPerTx,
      `value=${intent.value} maxSpendPerTx=${policy.maxSpendPerTx}`,
    );
    const spent = (await this.read({
      functionName: "spentInCurrentWindow",
      args: [intent.policyId],
    })) as bigint;
    const withinDay = intent.value <= policy.maxSpendPerDay - spent;
    check(
      "within_daily_limit",
      withinDay,
      `value=${intent.value} spentInWindow=${spent} maxSpendPerDay=${policy.maxSpendPerDay}`,
    );
    const balance = (await this.read({
      functionName: "policyBalance",
      args: [intent.policyId],
    })) as bigint;
    check("policy_funded", intent.value <= balance, `value=${intent.value} policyBalance=${balance}`);
    const used = (await this.read({ functionName: "usedNonce", args: [intent.policyId, intent.nonce] })) as boolean;
    check("nonce_unused", !used, `nonce=${intent.nonce}`);

    // 8. Contract simulation: eth_call validateIntent. This is the same
    //    code path execution uses, so any drift between the checks above
    //    and the contract surfaces here as a decoded revert reason.
    try {
      await this.client.readContract({
        address: this.registryAddress,
        abi: policyRegistryAbi,
        functionName: "validateIntent",
        args: [intent, signed.signature],
      });
      check("contract_simulation", true, "validateIntent eth_call passed");
    } catch (err) {
      let detail = err instanceof Error ? err.message : String(err);
      try {
        const data = (err as { data?: `0x${string}` }).data;
        if (data) {
          const decoded = decodeErrorResult({ abi: policyRegistryAbi, data });
          detail = `${decoded.errorName}(${JSON.stringify(decoded.args?.map(String) ?? [])})`;
        }
      } catch {
        /* keep raw message */
      }
      check("contract_simulation", false, detail);
    }

    const valid = reasons.length === 0;
    const proof =
      valid && signer && policy && intentHash
        ? await this.proofProvider.generateProof({ signed, policy, signer, intentHash })
        : null;

    return {
      valid,
      policyId: intent.policyId,
      signer,
      intentHash,
      checks,
      reasons,
      proof,
      evaluatedAtChainTime: chainNow,
    };
  }
}

/** Convenience one-shot for scripts/tests. */
export async function verifyIntent(signed: SignedIntent, opts: VerifierOptions): Promise<ProofOfCompliance> {
  return new HorkosVerifier(opts).verify(signed);
}
