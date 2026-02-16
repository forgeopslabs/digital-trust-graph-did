# DID Lifecycle and Auth Flows

## Wallet-Signed DID Lifecycle Overview

```mermaid
flowchart TD
  A[Wallet builds lifecycle request] --> B[Gateway forwards request to tx-intent endpoint]
  B --> C[Resolver validates DID payload and signer account]
  C --> D[Resolver returns tx intent with signerPayloadHex/callDataHex/nonce]
  D --> E[Wallet signs signerPayloadHex]
  E --> F[Wallet submits signed extrinsic directly to parachain RPC]
  F --> G[Extrinsic included and finalized by runtime]
  G --> H[Wallet polls tx status via API Gateway]
  H --> I[Resolver replays finalized events for DID state]
  I --> J[Client resolves DID and continues flow]
```

## Create Sequence (`POST /v1/tx-intents/dids`)

```mermaid
sequenceDiagram
  participant C as Client + Wallet
  participant GW as API Gateway
  participant RES as Resolver Service
  participant CC as did-chain-client
  participant RPC as Parachain RPC
  participant PAL as pallet_did

  C->>GW: POST /v1/tx-intents/dids (request + signerAccount)
  GW->>RES: Forward tx-intent request
  RES->>CC: build_create_did_intent(...)
  CC-->>RES: signerPayloadHex + callDataHex + nonce + chain metadata
  RES-->>GW: tx intent
  GW-->>C: tx intent
  C->>C: Sign signerPayloadHex with wallet key
  C->>RPC: author_submitExtrinsic(signedExtrinsicHex)
  RPC->>PAL: execute did.create
  PAL-->>RPC: DidChanged + storage update
  C->>GW: GET /v1/tx-status/{extrinsicHash}
  GW->>RES: tx status lookup
  RES->>CC: lookup_tx_status(...)
  CC-->>RES: finalized block metadata
  RES-->>GW: finalized status
  GW-->>C: finalized
```

## Update Sequence (`POST /v1/tx-intents/dids/{did}/update`)

```mermaid
sequenceDiagram
  participant C as Client + Wallet
  participant GW as API Gateway
  participant RES as Resolver Service
  participant CC as did-chain-client
  participant RPC as Parachain RPC
  participant PAL as pallet_did

  C->>GW: POST /v1/tx-intents/dids/{did}/update (patch + prevVersion + signerAccount)
  GW->>RES: Forward tx-intent request
  RES->>CC: build_update_did_intent(...)
  CC-->>RES: tx intent
  RES-->>GW: tx intent
  GW-->>C: tx intent
  C->>C: Sign signerPayloadHex
  C->>RPC: author_submitExtrinsic(...)
  RPC->>PAL: execute did.update (prevVersion checked in runtime)
  PAL-->>RPC: DidChanged(version+1)
  C->>GW: GET /v1/tx-status/{extrinsicHash}
  GW-->>C: in_block/finalized status
```

## Rotate Sequence (`POST /v1/tx-intents/dids/{did}/rotate-key`)

```mermaid
sequenceDiagram
  participant C as Client + Wallet
  participant GW as API Gateway
  participant RES as Resolver Service
  participant RPC as Parachain RPC
  participant PAL as pallet_did

  C->>GW: POST /v1/tx-intents/dids/{did}/rotate-key
  GW->>RES: Request rotate tx intent
  RES-->>GW: tx intent
  GW-->>C: tx intent
  C->>C: Sign signerPayloadHex with controller wallet key
  C->>RPC: author_submitExtrinsic(...)
  RPC->>PAL: execute did.rotate_keys
  PAL-->>RPC: DidChanged(operation=KeyRotated)
  C->>GW: GET /v1/tx-status/{extrinsicHash}
  GW-->>C: finalized status
```

## Deactivate Sequence (`POST /v1/tx-intents/dids/{did}/deactivate`)

```mermaid
sequenceDiagram
  participant C as Client + Wallet
  participant GW as API Gateway
  participant RES as Resolver Service
  participant RPC as Parachain RPC
  participant PAL as pallet_did

  C->>GW: POST /v1/tx-intents/dids/{did}/deactivate
  GW->>RES: Request deactivate tx intent
  RES-->>GW: tx intent
  GW-->>C: tx intent
  C->>C: Sign signerPayloadHex
  C->>RPC: author_submitExtrinsic(...)
  RPC->>PAL: execute did.deactivate
  PAL-->>RPC: DidChanged(operation=Deactivated)
  C->>GW: GET /v1/tx-status/{extrinsicHash}
  GW-->>C: finalized status
```

## Recover Sequence (`POST /v1/tx-intents/dids/{did}/recover`)

```mermaid
sequenceDiagram
  participant C as Client + Wallet
  participant GW as API Gateway
  participant RES as Resolver Service
  participant RPC as Parachain RPC
  participant PAL as pallet_did

  C->>GW: POST /v1/tx-intents/dids/{did}/recover
  GW->>RES: Request recover tx intent
  RES-->>GW: tx intent
  GW-->>C: tx intent
  C->>C: Sign signerPayloadHex
  C->>RPC: author_submitExtrinsic(...)
  RPC->>PAL: execute did.recover
  PAL-->>RPC: DidChanged(operation=Recovered)
  C->>GW: GET /v1/tx-status/{extrinsicHash}
  GW-->>C: finalized status
```

## Authentication Sequence (Finalized Snapshot Binding)

```mermaid
sequenceDiagram
  participant RP as Relying Party
  participant GW as API Gateway
  participant OP as OIDC Bridge
  participant RES as Resolver Service
  participant CC as did-chain-client
  participant RPC as Parachain RPC
  participant WAL as Wallet

  RP->>GW: GET /v1/auth/authorize
  GW->>OP: Forward authorize bootstrap
  OP-->>RP: challenge_required
  RP->>GW: POST /v1/auth/challenge
  GW->>OP: challenge request
  OP-->>WAL: DID challenge message
  WAL->>WAL: Sign with current DID key
  WAL->>GW: POST /v1/auth/verify(signature)
  GW->>OP: verify request
  OP->>RES: Resolve DID at finalized head
  RES->>CC: finalized head + DID replay
  CC->>RPC: query storage/events at finalized block
  RPC-->>CC: DID document + metadata
  CC-->>RES: document + version + finalizedBlock
  RES-->>OP: finalized DID snapshot
  OP->>OP: bind challenge to snapshot (version/controller/finalizedBlock)
  OP->>OP: verify replay + nonce + deactivation checks
  OP-->>GW: valid + authorizationCode
  GW-->>RP: verify result
  RP->>GW: POST /v1/auth/token
  GW->>OP: token exchange
  OP->>RES: resolve DID at finalized head (fresh read)
  OP->>OP: reject code if DID state changed since verify
  OP-->>RP: accessToken + idToken
```

## DID State Diagram

```mermaid
stateDiagram-v2
  [*] --> Unregistered
  Unregistered --> PendingCreate: submit create extrinsic
  PendingCreate --> ActiveFinalized: create finalized
  PendingCreate --> Rejected: invalid tx / stale / unauthorized

  ActiveFinalized --> PendingUpdate: submit did_update
  ActiveFinalized --> PendingRotate: submit did_rotate_key
  ActiveFinalized --> PendingDeactivate: submit did_deactivate
  ActiveFinalized --> PendingRecover: submit did_recover

  PendingUpdate --> ActiveFinalized: finalized
  PendingRotate --> ActiveFinalized: finalized
  PendingDeactivate --> DeactivatedFinalized: finalized
  PendingRecover --> ActiveFinalized: finalized

  PendingUpdate --> ActiveFinalized: retry/nonce conflict resolved
  PendingRotate --> ActiveFinalized: retry/nonce conflict resolved
  PendingDeactivate --> ActiveFinalized: failed / rejected
  PendingRecover --> DeactivatedFinalized: failed / rejected

  DeactivatedFinalized --> PendingRecover: recovery initiated
  DeactivatedFinalized --> [*]
  Rejected --> [*]
```
