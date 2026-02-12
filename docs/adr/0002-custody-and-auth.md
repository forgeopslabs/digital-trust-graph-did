# ADR 0002: Custody and Authentication Model

## Status
Accepted

## Context
The system objective is BYOI without third-party identity provider lock-in.

## Decision
- User keys are self-custodied; server-side user private keys are not allowed.
- Authentication uses DID challenge-response and is exposed to apps via OIDC bridge.
- Nonce replay protection, TTL, and audience/domain binding are mandatory.

## Consequences
- Wallet and SDK UX are critical for adoption.
- OIDC bridge must map DID-proof semantics into standards-compatible token flows.
