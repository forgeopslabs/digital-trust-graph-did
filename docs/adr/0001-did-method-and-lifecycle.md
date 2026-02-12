# ADR 0001: DID Method and Lifecycle Contract

## Status
Accepted

## Context
The platform requires a chain-native DID method supporting full lifecycle operations and self-custody.

## Decision
- DID method is `did:dtg:<network>:<id>`.
- Lifecycle operations are `create`, `update`, `rotate_key`, `recover`, and `deactivate`.
- DID lifecycle uses optimistic concurrency through `prev_version`.
- Deactivated DIDs are non-authenticating until successful recovery.

## Consequences
- Resolver and runtime must enforce consistent version semantics.
- Integrators receive deterministic conflict behavior for stale updates.
