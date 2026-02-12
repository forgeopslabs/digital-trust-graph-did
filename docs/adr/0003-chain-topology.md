# ADR 0003: Chain Topology and Rollout

## Status
Accepted

## Context
A direct parachain launch increases initial operational complexity and delivery risk.

## Decision
- Start with Polkadot SDK solochain architecture for v1.
- Keep runtime and APIs parachain-compatible to enable future migration.
- Use public permissionless DID writes with fee-based anti-spam controls.

## Consequences
- Faster initial iteration and validation.
- Later parachain migration requires chain-spec and deployment work, but not a full architecture rewrite.
