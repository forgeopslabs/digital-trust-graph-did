# M1 Runtime Implementation (Started)

This document captures the runtime-focused M1 implementation introduced in `crates/did-runtime`.

## Storage Maps (Runtime Simulation)

- `did_owner: HashMap<String, String>`
  - DID -> owner account.
- `did_records: HashMap<String, DidRecord>`
  - DID -> latest canonical DID document + history.
- `snapshots: HashMap<String, Vec<VersionedDidRecord>>`
  - DID -> state snapshots by finalized block.
- `balances: HashMap<String, u128>`
  - Account balances used for fee charging.
- `events: Vec<RuntimeEventEnvelope>`
  - Runtime event log with block attribution.

## Storage Growth and Constraints

- DID document growth is bounded by runtime config:
  - `max_verification_methods`
  - `max_services`
- Each successful lifecycle operation appends:
  - one fee event (`FeeCharged`)
  - one DID lifecycle event
  - one per-DID point-in-time snapshot
- Approximate per-operation growth is linear in DID payload size:
  - `O(methods + services + auth_refs + assertion_refs)` for snapshots and lifecycle event payloads.
- Constraint enforcement is applied before commit for create/update/rotate/deactivate/recover to prevent unbounded state growth from invalid transitions.

## Dispatch Handlers

- `did_create`
- `did_update`
- `did_rotate_key`
- `did_deactivate`
- `did_recover`

All dispatch handlers:
- validate ownership/actor/constraints before committing state,
- apply lifecycle mutations on a cloned record first (transaction-style),
- charge fee (`base_tx_fee`) on the target block,
- finalize block only after fee succeeds (failed dispatch does not advance block),
- emit `FeeCharged` and typed DID lifecycle event on the same block,
- persist block snapshot for point-in-time resolution.

## Runtime Error Codes

- `1001 DidAlreadyExists`
- `1002 DidNotFound`
- `1003 Unauthorized`
- `1004 InsufficientBalance`
- `1005 DidValidation`
- `1006 ConstraintsViolation`

## Resolver Chain Integration

`crates/did-resolver` now includes:
- `DidChainReader` trait,
- `DidRuntimeReader` adapter over `DidRuntime`,
- `CachedChainResolver` with finalized-block cache invalidation.

This provides a chain-backed resolution path for M1 while runtime pallet integration is advanced.

## Event-Replay Reconstruction APIs

`crates/did-runtime` now includes event-sourced reconstruction methods:
- `replay_did_record_at(did, at_block)`
- `replay_did_history_at(did, at_block)`

These methods rebuild DID state/history by replaying runtime events up to the target block, so resolver behavior aligns with chain event-sourcing semantics instead of relying only on snapshot state.

## Runtime Hardening Additions

- Caller must match declared `actor` for update/rotate/deactivate/recover operations.
- Runtime limits are enforced for all lifecycle paths, including recover.
- Added regression coverage for:
  - deactivated DID mutation rejection,
  - constraints violations in update/recover,
  - deterministic same-block fee+lifecycle event ordering,
  - no block advancement on failed fee checks.

Resolver service exposes this mode via:
- `RESOLVER_BACKEND=runtime`
- `GET /v1/dids/{did}?atBlock=<blockNumber>`
- `GET /v1/dids/{did}/history?atBlock=<blockNumber>`
