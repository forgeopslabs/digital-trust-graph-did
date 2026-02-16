# TypeScript SDK Usage and Versioning Policy

The TypeScript SDK package is `@digital-trust-graph/did-sdk` (`sdk/typescript`).

## Browser-Safe Surface

- Uses Fetch API (`fetch`) and Web Crypto helpers.
- No Node-only APIs (no `Buffer`, no filesystem dependencies).
- Exposes helpers for browser/mobile DID challenge signing.

## Core APIs

- DID methods:
  - `resolveDid`
  - `didHistory`
  - `createDid`
  - `updateDid`
  - `rotateKey`
  - `deactivateDid`
  - `recoverDid`
- Wallet tx-intent + chain write methods:
  - `createDidTxIntent`
  - `updateDidTxIntent`
  - `rotateKeyTxIntent`
  - `deactivateDidTxIntent`
  - `recoverDidTxIntent`
  - `txStatus`
  - `createDidWithWallet`
  - `updateDidWithWallet`
  - `rotateKeyWithWallet`
  - `deactivateDidWithWallet`
  - `recoverDidWithWallet`
- Auth methods:
  - `authorize`
  - `requestChallenge`
  - `verifyChallenge`
  - `exchangeToken`
- VC methods:
  - `issueVc`
  - `verifyVc`
  - `revokeVc`
  - `vcStatus`

## Integration Examples

- SPA flow example:
  - `sdk/typescript/examples/spa-login-flow.ts`
- Mobile flow example:
  - `sdk/typescript/examples/mobile-login-flow.ts`
- Wallet-signed chain write example:
  - `sdk/typescript/examples/wallet-chain-write-flow.ts`

Build examples:

```bash
pnpm --dir sdk/typescript run build:examples
```

Run SDK tests:

```bash
pnpm --dir sdk/typescript run test
```

## Wallet Adapter Contract

- `DidWalletAdapter` is pluggable and wallet-agnostic.
- The SDK ships `createPolkadotExtensionWalletAdapter(...)` for browser extension wallets.
- The write flow is:
  1. SDK requests tx intent from gateway (`/v1/tx-intents/...`)
  2. Wallet signs `signerPayloadHex`
  3. SDK builds signed extrinsic and submits directly to chain RPC (`author_submitExtrinsic`)
  4. SDK polls `/v1/tx-status/{extrinsicHash}` until `submitted`, `inBlock`, or `finalized`

Expected status interpretation:
- `submitted`: extrinsic hash accepted; continue polling.
- `inBlock`: included in block; wait for finality.
- `finalized`: lifecycle mutation is complete and safe for downstream auth/resolution flows.

## Key Custody Guidance

- Never send wallet private keys or raw seed phrases to backend APIs.
- Backend only receives DID document intent metadata; signing stays in wallet.
- For browser/mobile production, use wallet extension/hardware-backed signing and trusted RPC endpoints.

## Semver and Stability Policy

- Package follows semantic versioning.
- `MAJOR`:
  - Breaking API changes (method signatures, renamed/removed exported types).
- `MINOR`:
  - Backward-compatible additions (new optional fields, additive methods/types).
- `PATCH`:
  - Bug fixes, non-breaking internal behavior fixes, docs-only updates.

Compatibility rules:

- Existing exported SDK methods should remain source-compatible within a major line.
- Additive response fields are considered non-breaking.
- Breaking protocol changes require major version bump and migration notes.
