# DID Lifecycle and Auth Flows

## DID Lifecycle Flow

```mermaid
flowchart TD
  A[Wallet builds lifecycle request] --> B[API Gateway forwards to Resolver]
  B --> C[Resolver validates actor + prevVersion]
  C --> D[did-chain-client submits extrinsic]
  D --> E[Included in parachain block]
  E --> F{Finalized?}
  F -- No --> G[Wait/retry with nonce + timeout policy]
  G --> D
  F -- Yes --> H[Emit lifecycle event + tx metadata]
  H --> I[Resolver re-materializes DID from finalized events]
  I --> J[DID state returned with metadata]
  J --> K{Next operation}
  K -- update --> L[did_update]
  K -- rotate --> M[did_rotate_key]
  K -- deactivate --> N[did_deactivate]
  K -- recover --> O[did_recover]
  L --> D
  M --> D
  N --> D
  O --> D
```

## Lifecycle Mutation Sequence (Finality-Gated)

```mermaid
sequenceDiagram
  participant W as Wallet / Client
  participant GW as API Gateway
  participant RES as Resolver Service
  participant CC as did-chain-client
  participant PARA as Parachain Node
  participant PAL as pallet_did

  W->>GW: POST /v1/dids or mutation endpoint
  GW->>RES: Forward mutation payload
  RES->>CC: Build + submit typed extrinsic
  CC->>PARA: sign_and_submit_then_watch_default
  PARA->>PAL: execute lifecycle extrinsic
  PAL-->>PARA: lifecycle event + storage update
  PARA-->>CC: finalized block + extrinsic hash
  CC-->>RES: TxReceipt(finalized=true, block, hash)
  RES->>CC: replay_did_record_from_events(at finalized)
  CC-->>RES: canonical DID document + history
  RES-->>GW: 200 + document + metadata + tx
  GW-->>W: Finalized mutation response
```

## Authentication Sequence (Finality + Race Guards)

```mermaid
sequenceDiagram
  participant RP as Relying Party
  participant GW as API Gateway
  participant OP as OIDC Bridge
  participant RES as Resolver Service
  participant CC as did-chain-client
  participant PARA as Parachain Node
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
  RES->>CC: finalized head + replay_did_record_from_events
  CC->>PARA: query storage/events at finalized block
  PARA-->>CC: DID document + metadata
  CC-->>RES: document + version + finalizedBlock
  RES-->>OP: finalized verification material
  OP->>OP: enforce nonce/ttl/replay and DID version checks
  OP-->>GW: valid + authorizationCode
  GW-->>RP: verify result
  RP->>GW: POST /v1/auth/token
  GW->>OP: token exchange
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
