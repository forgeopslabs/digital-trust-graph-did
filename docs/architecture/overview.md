# `digital-trust-graph-did` Architecture

This repository implements the DID lifecycle and service layer for `did:dtg` using a Polkadot-SDK-oriented architecture.

## Component Diagram

```mermaid
flowchart LR
  subgraph Client
    W[Web App]
    M[Mobile App]
    RP[Relying Party App]
    TSDK[TypeScript SDK + Wasm Crypto]
    RSDK[Rust SDK]
  end

  subgraph Services
    GW[API Gateway REST/GraphQL]
    RES[Resolver Service]
    OIDC[OIDC Bridge]
    VC[Credential Service JWT-VC]
  end

  subgraph Chain
    NODE[Polkadot SDK Node]
    RT[Runtime Wasm]
    PDID[pallet_did]
  end

  W --> TSDK
  M --> TSDK
  RP --> RSDK
  TSDK --> GW
  RSDK --> GW
  GW --> RES
  GW --> OIDC
  GW --> VC
  RES --> NODE
  OIDC --> NODE
  VC --> NODE
  NODE --> RT --> PDID
```

## Service Layout

- Resolver service: DID create/update/rotate/recover/deactivate plus resolution APIs.
- OIDC bridge: challenge issuance, signature verification, replay protection, token exchange.
- Credential service: JWT VC issue/verify/revoke with DID-key checks and revocation anchor chain.
- API gateway: REST proxies plus GraphQL for consumer-friendly integration.
- SDKs: Rust and TypeScript wrappers for integrations.

## Chain Integration Status

- `pallet_did` implementation is now tracked as a reproducible overlay under `chain/overlays/parachain-template/pallets/did`.
- Runtime wiring changes are tracked under `chain/overlays/parachain-template/runtime`.
- Bootstrap applies overlays automatically via `scripts/apply_parachain_overlay.sh`.
- Runtime simulation with dispatch handlers and storage/event model remains available in `crates/did-runtime` for non-chain test paths.

## Security References

- Threat model: `docs/architecture/security-threat-model.md`
- Abuse controls: `docs/runbooks/abuse-mitigation-policy.md`
- Incident response: `docs/runbooks/security-incident-response.md`

## Operations References

- SLO and alerting: `docs/runbooks/slo-and-alerting.md`
- Load testing: `docs/runbooks/load-testing.md`
- Release checklist: `docs/runbooks/release-checklist.md`
- Rollback playbook: `docs/runbooks/rollback-playbook.md`
