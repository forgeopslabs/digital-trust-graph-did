# Error Taxonomy and Versioning Policy

This document defines canonical error code usage and compatibility rules for runtime dispatch and service APIs.

## Runtime Error Taxonomy

Runtime dispatch error codes are defined in `crates/did-runtime/src/lib.rs` and are stable once assigned.

| Code | Symbol | Meaning |
|---|---|---|
| 1001 | `DidAlreadyExists` | DID creation attempted for an existing DID |
| 1002 | `DidNotFound` | DID not found in runtime state |
| 1003 | `Unauthorized` | Caller is not authorized for requested operation |
| 1004 | `InsufficientBalance` | Account cannot pay required fee |
| 1005 | `DidValidation` | DID semantic validation failure |
| 1006 | `ConstraintsViolation` | Runtime-configured limits exceeded |

## Service Error Taxonomy

Services return `ErrorResponse` with HTTP status-derived code and message.

### Resolver Service Mapping

- `DidAlreadyExists` -> `409 Conflict`
- `DidNotFound` -> `404 Not Found`
- `Unauthorized` -> `403 Forbidden`
- `InsufficientBalance` -> `402 Payment Required`
- `DidValidation` -> `400 Bad Request`
- `ConstraintsViolation` -> `400 Bad Request`

### OIDC Bridge and API Gateway

- Validation failures -> `400 Bad Request`
- Missing resources -> `404 Not Found`
- Replay/conflict semantics -> `409 Conflict`
- Upstream connectivity failures (gateway) -> `502 Bad Gateway`

## Compatibility and Versioning Rules

### Runtime Extrinsics and Error Codes

- Existing error code numbers are immutable.
- New runtime errors are additive only.
- Error meanings cannot be repurposed.

### REST APIs

- Versioned under `/v1`.
- Additive response fields are allowed in `v1`.
- Breaking request/response changes require `/v2` endpoints.

#### DID Model Additions In `v1` (`#19`)

- The following DID fields are additive in `v1` and do not require new endpoints:
  - `controllers`
  - `alsoKnownAs`
  - `keyAgreement`
  - `capabilityInvocation`
  - `capabilityDelegation`
- Backward compatibility contract for existing clients:
  - Omission of these fields in `POST /v1/dids` and `POST /v1/dids/{did}/recover` is valid.
  - Missing fields deserialize to default empty arrays (or `null` for optional `controller`).
- Migration contract for existing persisted DID records:
  - Legacy records that predate these fields are accepted.
  - New fields default to empty collections during deserialization/resolution.
- Error taxonomy contract:
  - Invalid relationship references are surfaced as DID validation failures with stable semantic message:
    - `invalid verification relationship reference in <field>: <reference>`

### SDKs

- Rust and TypeScript SDKs follow semantic versioning.
- Breaking changes in public SDK API require major version increment.
- Backward-compatible feature additions require minor version increment.

## Deprecation Policy

- Deprecated fields/endpoints must be documented before removal.
- Removal requires one full milestone notice and migration notes in release docs.
