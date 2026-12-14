/**
 * Minimal ABI for PolicyRegistry — only what the SDK/verifier call.
 * Keep in sync with contracts/src/PolicyRegistry.sol.
 * The Intent tuple field ORDER and NAMES must match the contract struct,
 * otherwise the EIP-712 hash silently diverges.
 */
export const intentComponents = [
  { name: "policyId", type: "uint256" },
  { name: "targetContract", type: "address" },
  { name: "functionSelector", type: "bytes4" },
  { name: "calldataPayload", type: "bytes" },
  { name: "value", type: "uint256" },
  { name: "timestamp", type: "uint256" },
  { name: "nonce", type: "uint256" },
] as const;

export const policyRegistryAbi = [
  {
    type: "function",
    name: "getPolicy",
    stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "owner", type: "address" },
          { name: "agent", type: "address" },
          { name: "maxSpendPerTx", type: "uint256" },
          { name: "maxSpendPerDay", type: "uint256" },
          { name: "expiryTimestamp", type: "uint256" },
          { name: "windowStart", type: "uint256" },
          { name: "spentInWindow", type: "uint256" },
          { name: "revoked", type: "bool" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "validateIntent",
    stateMutability: "view",
    inputs: [
      { name: "intent", type: "tuple", components: intentComponents },
      { name: "signature", type: "bytes" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "verifyAndExecuteIntent",
    stateMutability: "nonpayable",
    inputs: [
      { name: "intent", type: "tuple", components: intentComponents },
      { name: "signature", type: "bytes" },
    ],
    outputs: [{ name: "returnData", type: "bytes" }],
  },
  {
    type: "function",
    name: "getIntentHash",
    stateMutability: "view",
    inputs: [{ name: "intent", type: "tuple", components: intentComponents }],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "recoverSignerFromIntent",
    stateMutability: "view",
    inputs: [
      { name: "intent", type: "tuple", components: intentComponents },
      { name: "signature", type: "bytes" },
    ],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "domainSeparator",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "isAllowedTarget",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "hasSelectorRestrictions",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "isSelectorAllowed",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
      { name: "selector", type: "bytes4" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "spentInCurrentWindow",
    stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "remainingDailyAllowance",
    stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "policyBalance",
    stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "usedNonce",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "nonce", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  // --- events: the pipeline indexer reconstructs receipts from these ---
  {
    type: "event",
    name: "IntentExecuted",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "owner", type: "address", indexed: true },
      { name: "agent", type: "address", indexed: true },
      { name: "target", type: "address", indexed: false },
      { name: "selector", type: "bytes4", indexed: false },
      { name: "value", type: "uint256", indexed: false },
      { name: "nonce", type: "uint256", indexed: false },
      { name: "intentHash", type: "bytes32", indexed: false },
    ],
  },
  // --- errors: so the verifier can decode reverts into reasons ---
  { type: "error", name: "PolicyNotFound", inputs: [{ name: "policyId", type: "uint256" }] },
  { type: "error", name: "PolicyRevokedError", inputs: [{ name: "policyId", type: "uint256" }] },
  {
    type: "error",
    name: "PolicyExpired",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "expiry", type: "uint256" },
      { name: "nowTs", type: "uint256" },
    ],
  },
  {
    type: "error",
    name: "TargetNotAllowed",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
    ],
  },
  {
    type: "error",
    name: "DangerousSelector",
    inputs: [{ name: "selector", type: "bytes4" }],
  },
  {
    type: "error",
    name: "ExceedsMaxPerTx",
    inputs: [
      { name: "value", type: "uint256" },
      { name: "maxSpendPerTx", type: "uint256" },
    ],
  },
  {
    type: "error",
    name: "ExceedsDailyLimit",
    inputs: [
      { name: "value", type: "uint256" },
      { name: "spent", type: "uint256" },
      { name: "maxSpendPerDay", type: "uint256" },
    ],
  },
  {
    type: "error",
    name: "NonceAlreadyUsed",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "nonce", type: "uint256" },
    ],
  },
  {
    type: "error",
    name: "InvalidSignatureSigner",
    inputs: [
      { name: "recovered", type: "address" },
      { name: "expectedAgent", type: "address" },
    ],
  },
  {
    type: "error",
    name: "ModuleRejected",
    inputs: [
      { name: "index", type: "uint256" },
      { name: "module", type: "address" },
    ],
  },
  {
    type: "function",
    name: "createPolicy",
    stateMutability: "nonpayable",
    inputs: [
      { name: "agent", type: "address" },
      { name: "maxSpendPerTx", type: "uint256" },
      { name: "maxSpendPerDay", type: "uint256" },
      { name: "allowedTargets", type: "address[]" },
      { name: "expiryTimestamp", type: "uint256" },
    ],
    outputs: [{ name: "policyId", type: "uint256" }],
  },
  {
    type: "function",
    name: "deposit",
    stateMutability: "payable",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [],
  },
  {
    type: "function",
    name: "setSelectorRestrictionsEnabled",
    stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
      { name: "enabled", type: "bool" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "setSelectorAllowed",
    stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "target", type: "address" },
      { name: "selector", type: "bytes4" },
      { name: "allowed", type: "bool" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "addPolicyModule",
    stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "module", type: "address" },
    ],
    outputs: [],
  },
  {
    type: "event",
    name: "PolicyCreated",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "owner", type: "address", indexed: true },
      { name: "agent", type: "address", indexed: true },
      { name: "maxSpendPerTx", type: "uint256", indexed: false },
      { name: "maxSpendPerDay", type: "uint256", indexed: false },
      { name: "expiryTimestamp", type: "uint256", indexed: false },
    ],
  },
] as const;

/**
 * Phase 4 — PolicyCommitmentRegistry (contracts/src/zk/PolicyCommitmentRegistry.sol).
 * Commitments are keyed by (policyId, asset) per spec D5; registration is
 * v1, supersede creates the next version (D8). `getCommitment` returns the
 * current version's commitment plus the core-policy snapshot taken at
 * registration (D7) so anyone can compare caps/expiry against the core
 * registry. Keep in sync with the contract; integrator re-derives from
 * `forge inspect` at Phase 4 integration.
 */
export const policyCommitmentRegistryAbi = [
  {
    type: "function",
    name: "registerCommitment",
    stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "asset", type: "address" },
      { name: "policyCommitment", type: "bytes32" },
      { name: "allowlistRoot", type: "bytes32" },
      { name: "initialSpendState", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "supersedeCommitment",
    stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "asset", type: "address" },
      { name: "newCommitment", type: "bytes32" },
      { name: "newAllowlistRoot", type: "bytes32" },
      { name: "newInitialSpendState", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "getCommitment",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "asset", type: "address" },
    ],
    outputs: [
      { name: "policyCommitment", type: "bytes32" },
      { name: "allowlistRoot", type: "bytes32" },
      { name: "initialSpendState", type: "bytes32" },
      { name: "registered", type: "bool" },
      { name: "version", type: "uint256" },
      { name: "snapMaxPerTx", type: "uint256" },
      { name: "snapMaxPerDay", type: "uint256" },
      { name: "snapExpiry", type: "uint256" },
      { name: "snapWindowStart", type: "uint256" },
      { name: "snapSpent", type: "uint256" },
      { name: "snapTimestamp", type: "uint256" },
    ],
  },
  {
    type: "event",
    name: "CommitmentRegistered",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "asset", type: "address", indexed: true },
      { name: "policyCommitment", type: "bytes32", indexed: false },
      { name: "allowlistRoot", type: "bytes32", indexed: false },
      { name: "initialSpendState", type: "bytes32", indexed: false },
      { name: "version", type: "uint256", indexed: false },
    ],
  },
  {
    type: "event",
    name: "CommitmentSuperseded",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "asset", type: "address", indexed: true },
      { name: "newCommitment", type: "bytes32", indexed: false },
      { name: "newAllowlistRoot", type: "bytes32", indexed: false },
      { name: "newInitialSpendState", type: "bytes32", indexed: false },
      { name: "version", type: "uint256", indexed: false },
    ],
  },
] as const;

/** Alias matching the contract name. */
export const commitmentRegistryAbi = policyCommitmentRegistryAbi;

/**
 * Phase 4 — ZKComplianceVerifier (contracts/src/zk/ZKComplianceVerifier.sol).
 * `submitProof` is permissionless and post-execution (D6): it requires the
 * core nonce to already be used, advances the per-(policyId, asset) spend
 * state, and burns the nullifier. The 9 public signals are assembled
 * onchain in the locked circuit order (see sdk/src/zk.ts). `verifyProof`
 * is the same argument list as a view passthrough for dashboards/eth_call.
 * The six commitment/state arguments are bytes32 (field elements < the
 * BN254 prime, zero-left-padded); proof points are uint256 arrays.
 */
export const zkComplianceVerifierAbi = [
  {
    type: "function",
    name: "currentSpendState",
    stateMutability: "view",
    inputs: [
      { name: "policyId", type: "uint256" },
      { name: "asset", type: "address" },
    ],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "constructor",
    inputs: [
      { name: "registry", type: "address" },
      { name: "commitments", type: "address" },
      { name: "groth16Verifier", type: "address" },
    ],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "submitProof",
    stateMutability: "nonpayable",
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
      { name: "proof", type: "uint256[8]" }, // flattened [a0,a1,b00,b01,b10,b11,c0,c1] (wrapper encoding)
    ],
    outputs: [],
  },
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
      { name: "proof", type: "uint256[8]" }, // flattened [a0,a1,b00,b01,b10,b11,c0,c1] (wrapper encoding)
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "event",
    name: "ProofVerified",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "asset", type: "address", indexed: true },
      { name: "intentHash", type: "bytes32", indexed: true },
      { name: "nullifier", type: "bytes32", indexed: false },
      { name: "spendStateAfter", type: "bytes32", indexed: false },
    ],
  },
  { type: "error", name: "NotRegistered", inputs: [] },
  { type: "error", name: "CommitmentMismatch", inputs: [] },
  { type: "error", name: "StateMismatch", inputs: [] },
  { type: "error", name: "NullifierUsed", inputs: [] },
  { type: "error", name: "NonceNotExecuted", inputs: [] },
  { type: "error", name: "InvalidProof", inputs: [] },
] as const;

/** Alias matching the contract name. */
export const zkVerifierAbi = zkComplianceVerifierAbi;

export const complianceAnchorAbi = [
  {
    type: "function",
    name: "submitBatch",
    stateMutability: "nonpayable",
    inputs: [
      { name: "merkleRoot", type: "bytes32" },
      { name: "receiptCount", type: "uint256" },
    ],
    outputs: [{ name: "batchIndex", type: "uint256" }],
  },
  {
    type: "function",
    name: "verifyInclusion",
    stateMutability: "pure",
    inputs: [
      { name: "leaf", type: "bytes32" },
      { name: "proof", type: "bytes32[]" },
      { name: "root", type: "bytes32" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "batchCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "totalReceiptsAnchored",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "getBatch",
    stateMutability: "view",
    inputs: [{ name: "batchIndex", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "root", type: "bytes32" },
          { name: "receiptCount", type: "uint256" },
          { name: "firstReceiptIndex", type: "uint256" },
          { name: "submitter", type: "address" },
          { name: "timestamp", type: "uint256" },
        ],
      },
    ],
  },
  {
    type: "event",
    name: "BatchAnchored",
    inputs: [
      { name: "batchIndex", type: "uint256", indexed: true },
      { name: "root", type: "bytes32", indexed: true },
      { name: "receiptCount", type: "uint256", indexed: false },
      { name: "firstReceiptIndex", type: "uint256", indexed: false },
      { name: "submitter", type: "address", indexed: false },
    ],
  },
] as const;
