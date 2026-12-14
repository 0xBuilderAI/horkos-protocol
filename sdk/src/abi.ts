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
