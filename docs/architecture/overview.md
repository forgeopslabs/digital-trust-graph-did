# `digital-trust-graph-did` Architecture

This repository implements the `did:dtg` lifecycle, DID-auth/OIDC bridge, and VC services on a Polkadot-SDK parachain runtime authority model with wallet-signed BYOI writes.

## Component Diagram

```mermaid
flowchart LR
  subgraph Client_Integrations
    W[Web App + Wallet]
    M[Mobile App + Wallet]
    RP[Relying Party]
    TSDK[TypeScript SDK + Wasm]
    RSDK[Rust SDK]
  end

  subgraph Service_Plane
    GW[API Gateway]
    RES[Resolver Service]
    OIDC[OIDC Bridge Service]
    VC[VC Service]
    CHAINCLI[did-chain-client typed Subxt]
  end

  subgraph Chain_Plane
    RPC[Parachain RPC/WS Endpoint]
    COL[Collator Node]
    RT[Parachain Runtime Wasm]
    PDID[pallet_did]
    RELAY[Relay Chain Validators]
  end

  W --> TSDK
  M --> TSDK
  RP --> RSDK
  TSDK --> GW
  RSDK --> GW
  GW --> RES
  GW --> OIDC
  GW --> VC
  W --> RPC
  M --> RPC

  RES --> CHAINCLI
  OIDC --> CHAINCLI
  VC --> CHAINCLI
  CHAINCLI --> RPC
  RPC --> COL
  COL --> RT --> PDID
  COL <--> RELAY
```

## Deployment Diagram

```mermaid
flowchart TD
  subgraph CI_CD
    CI[GitHub Actions]
    META[scripts/update_did_chain_metadata.sh]
    E2E[scripts/interop/run_polkadot_chain_e2e.sh]
  end

  subgraph Runtime_Topology
    RELAY[Relay Chain]
    PARA[Parachain Collator/Node]
    RUNTIME[Runtime Wasm + pallet_did]
  end

  subgraph Service_Deployment
    RESD[resolver-service]
    OIDCD[oidc-bridge-service]
    VCD[vc-service]
    GWD[api-gateway]
  end

  subgraph Client_Trust_Domain
    CW[User Wallets]
  end

  CI --> E2E
  CI --> META
  E2E --> PARA
  META --> RESD
  META --> OIDCD
  META --> VCD
  RESD --> PARA
  OIDCD --> PARA
  VCD --> PARA
  GWD --> RESD
  GWD --> OIDCD
  GWD --> VCD
  CW --> PARA
  PARA <--> RELAY
  PARA --> RUNTIME
```

## Authority Boundaries

- Runtime authority: `pallet_did` is the canonical source for DID mutation state and event history.
- Resolver authority: DID resolution output is materialized from finalized chain data (`resolvedBlock`/`finalizedBlock`).
- Auth authority: OIDC code/token decisions are gated on finalized DID state at verification time.
- Write authority: user wallets sign DID lifecycle extrinsics directly; services only mint tx intents and validate state.

## Service Responsibilities

- Resolver: DID standards envelopes, history and `atBlock` resolution, plus tx-intent minting for wallet submission.
- OIDC bridge: challenge issuance, proof verification, replay prevention, authorization-code/token exchange.
- VC service: JWT VC issue/verify/revoke with DID key resolution and revocation anchoring.
- API gateway: integration surface and upstream orchestration for resolver, auth, and VC flows.

## Write Path Trust Guarantees

- Backend services do not hold end-user chain signing keys.
- Chain-mode mutation endpoints are blocked; wallet tx-intent endpoints are the canonical mutation interface.
- DID lifecycle authorization is enforced on-chain by controller-account checks and validated in chain E2E CI.

## Chain Integration Artifacts

- Runtime/pallet overlay: `chain/overlays/parachain-template/pallets/did`.
- Runtime wiring overlay: `chain/overlays/parachain-template/runtime`.
- Pinned Subxt metadata: `crates/did-chain-client/metadata/parachain.scale`.
- Metadata refresh script: `scripts/update_did_chain_metadata.sh`.

## Standards Mapping

W3C DID Core v1.1 compatibility-to-implementation mapping is maintained in `docs/methods/did-dtg-method-spec.v1.md`.

## Security References

- Threat model: `docs/architecture/security-threat-model.md`
- Abuse controls: `docs/runbooks/abuse-mitigation-policy.md`
- Security incident response: `docs/runbooks/security-incident-response.md`

## Operations References

- Polkadot runtime upgrades and node incident response: `docs/runbooks/polkadot-runtime-upgrade-and-operator-response.md`
- Chain bootstrap and local topology: `docs/runbooks/polkadot-template-bootstrap.md`
- Chain E2E validation: `docs/runbooks/polkadot-chain-e2e-validation.md`
- BYOI cutover and migration: `docs/runbooks/byoi-cutover-and-migration.md`
- Release checklist: `docs/runbooks/release-checklist.md`
- Rollback playbook: `docs/runbooks/rollback-playbook.md`
