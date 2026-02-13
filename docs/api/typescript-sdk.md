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

Build examples:

```bash
npm run build:examples --prefix sdk/typescript
```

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
