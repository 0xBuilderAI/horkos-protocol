# Horkos Dashboard

Public, read-only agent-account dashboard (Phase 3, spec §5.4). No wallet
connect, no backend — only viem view-call RPC reads and an optional fetch of
the receipts export (`receipts-export.json`). Receipt inclusion proofs are
verified entirely in the browser (`src/lib/verify.ts`): the leaf hash is
recomputed from the receipt fields and folded through the proof to the batch
root, so the receipts file may be served by anyone.

## Run

```bash
npm install
npm run dev        # or: npm run build && npm run preview
```

## Inputs

URL query params (highest priority) or `VITE_*` env vars
(`VITE_REGISTRY_ADDRESS`, `VITE_ANCHOR_ADDRESS`, `VITE_POLICY_ID`,
`VITE_RPC_URL`, `VITE_RECEIPTS_URL`):

```
?registry=0x…&anchor=0x…&policyId=0&rpc=https://…&receipts=https://…/receipts-export.json
```

Receipts can also be loaded by dropping the export file onto the page.

## Verify check

`test-verify.mts` proves, without a browser, that a tampered receipt fails
local verification (changed `valueWei` and flipped `valid` both fail; the
agent score's invalid-cap-at-49 is also spot-checked):

```bash
npm run test-verify   # tsx test-verify.mts
```
