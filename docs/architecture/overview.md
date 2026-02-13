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
    POPS[pallet_did_ops]
    PFEES[pallet_did_fees]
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
  RT --> POPS
  RT --> PFEES
```

## Service Layout

- Resolver service: DID create/update/rotate/recover/deactivate plus resolution APIs.
- OIDC bridge: challenge issuance, signature verification, replay protection, token exchange.
- Credential service: JWT VC issue/verify/revoke with DID-key checks and revocation anchor chain.
- API gateway: REST proxies plus GraphQL for consumer-friendly integration.
- SDKs: Rust and TypeScript wrappers for integrations.

## Chain Integration Status

- Runtime-level pallet integration is staged via bootstrap runbook and scripts.
- Service/domain logic already enforces lifecycle/version semantics required for chain extrinsics.
- Runtime simulation with dispatch handlers and storage/event model is implemented in `crates/did-runtime`.

## Security References

- Threat model: `docs/architecture/security-threat-model.md`
- Abuse controls: `docs/runbooks/abuse-mitigation-policy.md`
- Incident response: `docs/runbooks/security-incident-response.md`

## Operations References

- SLO and alerting: `docs/runbooks/slo-and-alerting.md`
- Load testing: `docs/runbooks/load-testing.md`
- Release checklist: `docs/runbooks/release-checklist.md`
- Rollback playbook: `docs/runbooks/rollback-playbook.md`
