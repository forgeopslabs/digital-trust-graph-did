# did:dtg DID Method Specification

- Spec version: `1.0.0`
- Status: Draft for implementation-conformance gating
- DID Core baseline: W3C DID Core v1.0
- DID Core v1.1: tracked via feature flags and compatibility matrix

## 1. Method Name And Syntax

Method name: `dtg`

Method-specific identifier syntax:

```abnf
did                = "did:dtg:" network ":" method-id
network            = 1*( ALPHA / DIGIT / "-" / "_" )
method-id          = 1*( ALPHA / DIGIT / "-" / "_" / "." )
did-url-fragment   = did "#" 1*( ALPHA / DIGIT / "-" / "_" / "." )
```

Method requirements:
- `did:dtg` identifiers MUST include `network` and `method-id`.
- Resolver/parser MUST reject malformed DID identifiers.
- Relationship references MAY be local fragments (`#key-1`) or absolute DID URL references.

## 2. DID Document Model

`did:dtg` documents use the DID Core shape plus method-supported properties:

- `id`
- `controller` and `controllers` (set semantics)
- `alsoKnownAs`
- `verificationMethod`
- `authentication`
- `assertionMethod`
- `keyAgreement`
- `capabilityInvocation`
- `capabilityDelegation`
- `service`

Method requirements:
- Collections with set semantics MUST be normalized (deduplicated, deterministic ordering).
- Verification relationship references MUST resolve to existing local verification methods when local.
- Invalid references MUST be rejected with stable validation errors.

## 3. Lifecycle Operations

Supported lifecycle operations:
- create
- update
- rotate-key
- deactivate
- recover

Operation mapping:
- `POST /v1/dids` -> create
- `PATCH /v1/dids/{did}` -> update
- `POST /v1/dids/{did}/rotate-key` -> rotate-key
- `POST /v1/dids/{did}/deactivate` -> deactivate
- `POST /v1/dids/{did}/recover` -> recover

Concurrency and state requirements:
- mutable operations MUST enforce version preconditions (`prevVersion`).
- deactivated DID documents MUST reject update/rotate until successful recover.
- recover MUST reactivate DID and replace verification method material.

## 4. Resolver Behavior

Standards envelope endpoints:
- `GET /v1/identifiers/{did}`
- `GET /v1/dereference?didUrl=...`

Resolver output requirements:
- resolution envelope MUST include:
  - `didDocument`
  - `didResolutionMetadata`
  - `didDocumentMetadata`
- dereferencing envelope MUST include:
  - `dereferencingMetadata`
  - `contentStream`
  - `contentMetadata`

Required resolver error taxonomy:
- `invalid-did`
- `invalid-did-url`
- `not-found`
- `deactivated`
- `representation-not-supported`

## 5. Verification Methods And Key Material

Declared method key types:
- `ed25519`
- `sr25519`
- `secp256k1`

Key material:
- DID document key material uses `publicKeyMultibase`.
- Ed25519 auth-related verification in OIDC/VC paths uses:
  - multibase-encoded public keys, or
  - `base64:` prefixed 32-byte key encoding where explicitly supported by services.

## 6. Security And Privacy Considerations

- DID ownership and lifecycle mutations MUST enforce actor/caller authorization.
- challenge/response authentication MUST bind DID, domain, audience/client, nonce, and expiry.
- replay attempts MUST be rejected for challenges and authorization codes.
- deactivated DID documents SHOULD be surfaced explicitly in resolver metadata.
- correlation risk SHOULD be minimized by avoiding unnecessary PII in DID document/service metadata.

## 7. Normative Conformance Statements

`did:dtg` implementations claiming conformance to this spec MUST satisfy:

- `DTG-REQ-001`: accept only syntactically valid `did:dtg` identifiers.
- `DTG-REQ-002`: support create/update/rotate-key/deactivate/recover lifecycle operations.
- `DTG-REQ-003`: support `alsoKnownAs`, `keyAgreement`, `capabilityInvocation`, `capabilityDelegation`.
- `DTG-REQ-004`: support `controller` and `controllers` with normalized set semantics.
- `DTG-REQ-005`: reject invalid relationship references with stable validation taxonomy.
- `DTG-REQ-006`: expose standards-style resolution envelope endpoint.
- `DTG-REQ-007`: expose DID URL dereferencing endpoint for verification-method/service targets.
- `DTG-REQ-008`: support representation negotiation (`application/did+json`, `application/did+ld+json`).
- `DTG-REQ-009`: emit stable resolver error codes: invalid-did, invalid-did-url, not-found, deactivated.
- `DTG-REQ-010`: maintain backward compatibility for additive fields in `/v1` payloads.
- `DTG-REQ-011`: preserve default-empty behavior for additive fields for legacy stored/request payloads.
- `DTG-REQ-012`: provide automated contract/conformance tests in CI tied to this method profile.

## 8. Compatibility Policy (DID Core v1.0 / v1.1)

Mandatory baseline:
- DID Core v1.0 compatibility is REQUIRED.

v1.1 draft tracking matrix (feature-flag guided):

| Feature Flag | Purpose | Default | Current State |
|---|---|---|---|
| `did_v11.representation_profiles` | additional representation profile handling | off | partially tracked |
| `did_v11.document_metadata_ext` | DID document metadata extensions | off | not implemented |
| `did_v11.multikey_material` | expanded key material conventions | off | not implemented |

Rules:
- v1.1 draft features MUST be additive and behind explicit feature flags/policy.
- enabling v1.1 draft features MUST NOT break v1.0 baseline behavior.

## 9. W3C DID v1.1 On-Chain Mapping

This section makes the implementation mapping explicit for the chain-integrated architecture.

| DID Core Concept | `did:dtg` On-Chain Choice | Implementation Anchor |
|---|---|---|
| Canonical DID authority | Finalized parachain state/events are the source of truth for DID documents. | `pallet_did` + chain-backed resolver replay |
| DID lifecycle mutation | DID writes are runtime extrinsics (`create`, `update`, `rotate`, `deactivate`, `recover`) with version preconditions. | resolver chain mode + `did-chain-client` |
| DID document production | DID document is materialized from finalized state/event sourcing, then serialized as W3C representations. | `resolver-service` resolution envelopes |
| Version/deactivation metadata | `versionId`, deactivated state, and finalized resolution block are returned in metadata. | `/v1/identifiers/{did}` and `/v1/dids/{did}` responses |
| DID URL dereferencing | Verification method and service dereference targets are resolved from canonical DID document state. | `/v1/dereference` |
| Representation negotiation | `application/did+json` and `application/did+ld+json` supported with explicit unsupported-representation errors. | resolver representation negotiation path |
| Controller and relationship semantics | `controller`/`controllers` and verification relationships are validated with deterministic set/ref constraints before commit. | `did-core` + runtime validation |
| v1.1 draft features | v1.1 deltas remain additive, feature-flagged, and non-breaking to v1.0 baseline behavior. | `did-dtg-conformance-profile.v1.json` + `did-v1.1-breaking-change-policy.md` |
