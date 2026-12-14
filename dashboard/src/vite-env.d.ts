/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_REGISTRY_ADDRESS?: string;
  readonly VITE_ANCHOR_ADDRESS?: string;
  readonly VITE_POLICY_ID?: string;
  readonly VITE_RPC_URL?: string;
  readonly VITE_RECEIPTS_URL?: string;
  readonly VITE_ZK_VERIFIER?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
