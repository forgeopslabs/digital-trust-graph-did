# DID Lifecycle and Auth Flows

## DID Lifecycle Flow

```mermaid
flowchart TD
  A[Generate keypair in wallet] --> B[Build create payload]
  B --> C[Sign payload locally]
  C --> D[Submit did_create extrinsic]
  D --> E{Finalized?}
  E -- No --> F[Retry and inspect fee/errors]
  E -- Yes --> G[DID Active]
  G --> H[Resolve DID document]
  G --> I[Update service/keys]
  I --> J[did_update or did_rotate_key]
  J --> G
  G --> K{Compromised?}
  K -- Yes --> L[Recovery key flow]
  L --> M[did_recover]
  M --> G
  K -- No --> N{Deactivate requested?}
  N -- Yes --> O[did_deactivate]
  O --> P[DID Deactivated]
  N -- No --> G
```

## Authentication Sequence

```mermaid
sequenceDiagram
  participant U as User Wallet
  participant RP as Relying Party
  participant OP as OIDC Bridge
  participant RS as Resolver
  participant CH as DID Chain

  RP->>OP: /authorize(client_id, redirect_uri, nonce)
  OP-->>U: DID challenge
  U->>U: Sign challenge with DID key
  U->>OP: Signature + DID
  OP->>RS: Resolve DID key material
  RS->>CH: Query DID state
  CH-->>RS: DID doc + metadata
  RS-->>OP: Verification material
  OP->>OP: Verify signature + nonce + ttl + replay
  OP-->>RP: Authorization code
  RP->>OP: /token
  OP-->>RP: Access token + ID token
```

## DID State Diagram

```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> PendingOnChain: submit create
  PendingOnChain --> Active: finalized
  Active --> Active: update service
  Active --> Active: rotate key
  Active --> RecoveryPending: initiate recovery
  RecoveryPending --> Active: recover success
  RecoveryPending --> Compromised: recover failed/expired
  Active --> Deactivated: deactivate
  Compromised --> Deactivated: force deactivate
  Deactivated --> [*]
```
